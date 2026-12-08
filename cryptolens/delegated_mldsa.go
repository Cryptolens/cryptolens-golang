//go:build go1.27
// +build go1.27

package cryptolens

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// BeginMLDSADelegatedLogin creates the browser approval URL and a redemption function.
// The function returns an empty token and no error while the user has yet to approve.
func BeginMLDSADelegatedLogin(parentToken, machineCode, appName string, expires int) (string, func(context.Context) (string, error), error) {
	tokenJSON, err := base64.StdEncoding.DecodeString(parentToken)
	var fields []string
	if err != nil || json.Unmarshal(tokenJSON, &fields) != nil || len(fields) == 0 ||
		machineCode == "" || appName == "" || expires <= 0 {
		return "", nil, errors.New("invalid delegated authorization settings")
	}
	tokenID, err := strconv.ParseInt(fields[0], 10, 32)
	if err != nil || tokenID <= 0 {
		return "", nil, errors.New("invalid delegated parent token ID")
	}

	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return "", nil, err
	}
	var nonce [30]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", nil, err
	}
	authorization := base64.StdEncoding.EncodeToString(nonce[:])
	query := url.Values{
		"Algorithm": {"1"}, "TokenId": {strconv.FormatInt(tokenID, 10)}, "MachineCode": {machineCode},
		"VendorAppName": {appName}, "Expires": {strconv.Itoa(expires)}, "AuthorizationToken": {authorization},
		"PublicKey": {base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())},
		"Scope":     {"{\"GetLicenseKeys\":true}"},
	}

	var mu sync.Mutex
	consumed := false
	complete := func(ctx context.Context) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if consumed {
			return "", errors.New("the approval was already used")
		}
		params := url.Values{"AuthorizationToken": {authorization}}
		data, err := delegatedMLDSARequest(ctx, "auth/GetChallenge", parentToken, params)
		if err != nil {
			return "", err
		}
		var challenge struct {
			Result    *int
			Message   string
			Algorithm int
			Challenge string
		}
		if err := json.Unmarshal(data, &challenge); err != nil {
			return "", err
		}
		if challenge.Result != nil && *challenge.Result == 1 && challenge.Message == "The authorization request could not be found." {
			return "", nil
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(challenge.Challenge)
		if err != nil || len(raw) != 30 || challenge.Algorithm != 1 || challenge.Result == nil || *challenge.Result != 0 {
			return "", errors.New("invalid ML-DSA approval challenge")
		}
		now := time.Now().Unix()
		var payload [38]byte
		copy(payload[:30], raw)
		binary.LittleEndian.PutUint64(payload[30:], uint64(now))
		signature, err := key.Sign(nil, payload[:], &mldsa.Options{Context: "DevolensDelegatedAccessTokenV1"})
		if err != nil {
			return "", err
		}
		params.Set("Date", strconv.FormatInt(now, 10))
		params.Set("SignedChallenge", base64.StdEncoding.EncodeToString(signature))
		data, err = delegatedMLDSARequest(ctx, "auth/GetToken", parentToken, params)
		if err != nil {
			return "", err
		}
		var result struct {
			Result *int
			Token  string
		}
		if json.Unmarshal(data, &result) != nil || result.Result == nil || *result.Result != 0 || result.Token == "" {
			return "", errors.New("delegated authorization failed")
		}
		consumed = true
		return result.Token, nil
	}
	return "https://app.cryptolens.io/User/AuthorizeApp?" + query.Encode(), complete, nil
}

// GetDelegatedLicensesMLDSA retrieves and verifies the collection for the requesting device.
func GetDelegatedLicensesMLDSA(ctx context.Context, token string, publisher []byte, machineCode string) ([]json.RawMessage, error) {
	response, err := delegatedMLDSARequest(ctx, "user/GetLicenseKeys", token, url.Values{
		"MachineCode": {machineCode}, "LicenseFormat": {LocalMLDSALicenseFormat},
	})
	if err != nil {
		return nil, err
	}
	return VerifyDelegatedLicensesMLDSA(response, publisher, machineCode)
}

// VerifyDelegatedLicensesMLDSA authenticates the collection and enforces device and freshness checks.
func VerifyDelegatedLicensesMLDSA(response, publisher []byte, machineCode string) ([]json.RawMessage, error) {
	payload, err := verifyMLDSAEnvelope(response, publisher, "MLDsaLicenseKeysV1")
	if err != nil {
		return nil, err
	}
	var claims struct {
		SignDate              *int64
		ActivatedMachineCodes []*string
		Licenses              []json.RawMessage
	}
	now := time.Now().Unix()
	if json.Unmarshal(payload, &claims) != nil || claims.SignDate == nil || *claims.SignDate < now-300 || *claims.SignDate > now+30 ||
		claims.ActivatedMachineCodes == nil || claims.Licenses == nil ||
		slices.Contains(claims.ActivatedMachineCodes, nil) ||
		(len(claims.ActivatedMachineCodes) > 0 && !slices.ContainsFunc(claims.ActivatedMachineCodes, func(value *string) bool { return *value == machineCode })) {
		return nil, errors.New("invalid or unauthorized signed license collection")
	}
	for _, license := range claims.Licenses {
		var identity struct {
			ProductID int
			Key       string
		}
		if json.Unmarshal(license, &identity) != nil || identity.ProductID <= 0 || strings.TrimSpace(identity.Key) == "" {
			return nil, errors.New("invalid license identity in the signed collection")
		}
	}
	return claims.Licenses, nil
}

func delegatedMLDSARequest(ctx context.Context, endpoint, token string, params url.Values) ([]byte, error) {
	params.Set("token", token)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.cryptolens.io/api/"+endpoint, strings.NewReader(params.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("delegated request failed")
	}
	const limit = 8 * 1024 * 1024
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if len(body) > limit {
		return nil, errors.New("delegated response exceeds 8 MiB")
	}
	return body, nil
}
