//go:build go1.27
// +build go1.27

package cryptolens

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// LocalMLDSALicenseFormat requests a local ML-DSA-44 response.
const LocalMLDSALicenseFormat = "MLDsaV1"

const (
	hostedMLDSATimeout          = 30 * time.Second
	maxHostedMLDSAResponseBytes = 8 * 1024 * 1024
)

// KeyActivateMLDSA activates a hosted license and returns its verified claims.
func KeyActivateMLDSA(token string, trustedPublisherKeyPEM []byte, args KeyActivateArguments) (json.RawMessage, error) {
	parameters := url.Values{
		"MachineCode":          {args.MachineCode},
		"FieldsToReturn":       {strconv.Itoa(args.FieldsToReturn)},
		"FloatingTimeInterval": {strconv.Itoa(args.FloatingTimeInterval)},
		"MaxOverdraft":         {strconv.Itoa(args.MaxOverdraft)},
	}
	return requestHostedMLDSA("Activate", token, trustedPublisherKeyPEM, args.ProductId, args.Key, parameters)
}

// KeyGetKeyMLDSA retrieves and verifies a hosted license without activating a device.
func KeyGetKeyMLDSA(token string, trustedPublisherKeyPEM []byte, productID int, licenseKey string) (json.RawMessage, error) {
	return requestHostedMLDSA("GetKey", token, trustedPublisherKeyPEM, productID, licenseKey, url.Values{})
}

func requestHostedMLDSA(action, token string, trustedPublisherKeyPEM []byte, productID int, licenseKey string, parameters url.Values) (json.RawMessage, error) {
	if _, _, err := parseMLDSA44PublicKey(trustedPublisherKeyPEM); err != nil {
		return nil, err
	}
	parameters.Set("token", token)
	parameters.Set("ProductId", strconv.Itoa(productID))
	parameters.Set("Key", licenseKey)
	parameters.Set("LicenseFormat", LocalMLDSALicenseFormat)

	body, err := postHostedMLDSA("https://api.cryptolens.io/api/key/"+action, parameters, hostedMLDSATimeout)
	if err != nil {
		return nil, err
	}
	return VerifyLocalMLDSALicense(body, trustedPublisherKeyPEM, productID, licenseKey)
}

func postHostedMLDSA(endpoint string, parameters url.Values, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(parameters.Encode()))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if err := checkLicenseHTTPStatus(response); err != nil {
		return nil, err
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, maxHostedMLDSAResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxHostedMLDSAResponseBytes {
		return nil, errors.New("hosted ML-DSA response exceeds 8 MiB")
	}

	// Both RSA and ML-DSA can return an API error instead of a signed license.
	var outcome struct {
		Result  int
		Message string
	}
	if err := json.Unmarshal(body, &outcome); err != nil {
		return nil, err
	}
	if err := licenseResultError(outcome.Result, outcome.Message); err != nil {
		return nil, err
	}
	return body, nil
}

// VerifyMLDSAActivationFile reads a hosted .skm file and verifies it with the pinned publisher key.
// Apply machine, expiry and other license rules to the returned claims.
func VerifyMLDSAActivationFile(path string, trustedPublisherKeyPEM []byte, productID int, licenseKey string) (json.RawMessage, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	const maxSize = 8 * 1024 * 1024
	content, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if err != nil {
		return nil, err
	}
	if len(content) > maxSize {
		return nil, errors.New("the activation file exceeds 8 MiB")
	}
	return VerifyLocalMLDSALicense(content, trustedPublisherKeyPEM, productID, licenseKey)
}

// VerifyLocalMLDSALicense returns signed claims after verifying the pinned server key and license identity.
// The application must enforce its own machine, expiry and lease rules.
func VerifyLocalMLDSALicense(responseJSON, trustedPublicKeyPEM []byte, productID int, licenseKey string) (json.RawMessage, error) {
	payload, err := verifyMLDSAEnvelope(responseJSON, trustedPublicKeyPEM, LocalMLDSALicenseFormat)
	if err != nil {
		return nil, err
	}
	var signed struct{ License json.RawMessage }
	if err := json.Unmarshal(payload, &signed); err != nil {
		return nil, err
	}
	var identity struct {
		ProductID *int
		Key       *string
	}
	if err := json.Unmarshal(signed.License, &identity); err != nil {
		return nil, err
	}
	if identity.ProductID == nil || *identity.ProductID != productID || identity.Key == nil || !licenseKeysMatch(*identity.Key, licenseKey) {
		return nil, errors.New("signed license claims do not match the request")
	}
	return signed.License, nil
}

func parseMLDSA44PublicKey(trustedPublicKeyPEM []byte) (*mldsa.PublicKey, []byte, error) {
	keyText := strings.TrimSpace(string(trustedPublicKeyPEM))
	var der []byte
	var err error
	if strings.Contains(keyText, "-----BEGIN ") {
		block, _ := pem.Decode(trustedPublicKeyPEM)
		if block == nil || block.Type != "PUBLIC KEY" {
			return nil, nil, errors.New("a trusted ML-DSA-44 public key is required")
		}
		der = block.Bytes
	} else {
		der, err = base64.StdEncoding.Strict().DecodeString(keyText)
		if err != nil {
			return nil, nil, err
		}
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, nil, err
	}
	publicKey, ok := key.(*mldsa.PublicKey)
	if !ok || publicKey.Parameters() != mldsa.MLDSA44() {
		return nil, nil, errors.New("a trusted ML-DSA-44 public key is required")
	}
	return publicKey, der, nil
}

func verifyMLDSAEnvelope(responseJSON, trustedPublicKeyPEM []byte, expectedFormat string) ([]byte, error) {
	var response struct {
		Result        *int
		SignedPayload string
		Signature     string
	}
	if err := json.Unmarshal(responseJSON, &response); err != nil {
		return nil, err
	}
	if response.Result == nil || *response.Result != 0 || response.SignedPayload == "" || response.Signature == "" {
		return nil, errors.New("response does not contain an ML-DSA license")
	}

	payload, err := base64.StdEncoding.Strict().DecodeString(response.SignedPayload)
	if err != nil {
		return nil, err
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(response.Signature)
	if err != nil {
		return nil, err
	}
	publicKey, der, err := parseMLDSA44PublicKey(trustedPublicKeyPEM)
	if err != nil {
		return nil, err
	}
	if len(signature) != mldsa.MLDSA44SignatureSize {
		return nil, errors.New("invalid ML-DSA-44 signature size")
	}
	if err := mldsa.Verify(publicKey, payload, signature, nil); err != nil {
		return nil, err
	}

	var signed struct {
		Format    string
		Algorithm string
		KeyID     string
	}
	if !utf8.Valid(payload) {
		return nil, errors.New("invalid UTF-8 in the signed license")
	}
	if err := json.Unmarshal(payload, &signed); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(der)
	if signed.Format != expectedFormat || signed.Algorithm != "ML-DSA-44" ||
		signed.KeyID != hex.EncodeToString(digest[:]) {
		return nil, errors.New("signed ML-DSA format or key identifier is invalid")
	}
	return payload, nil
}
