//go:build go1.27
// +build go1.27

package cryptolens

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// KeyClient selects a trusted public key and signature algorithm for Activate and GetKey.
// When SignatureAlgorithm is empty, the trusted public key selects the algorithm.
type KeyClient struct {
	PublicKey          string
	SignatureAlgorithm string
	ServerURL          string
}

// SignedLicense contains verified license claims and the original signed response.
// Apply your application's license rules to Claims. Use ToBytes for offline storage.
type SignedLicense struct {
	Claims   json.RawMessage
	response []byte
}

// ToBytes returns a copy of the signed response, independent of changes to Claims.
func (license SignedLicense) ToBytes() ([]byte, error) {
	if len(license.response) == 0 {
		return nil, errors.New("no signed license response to save")
	}
	return bytes.Clone(license.response), nil
}

// Activate activates a license and returns its verified claims.
func (client KeyClient) Activate(token string, args KeyActivateArguments) (json.RawMessage, error) {
	license, err := client.ActivateSigned(token, args)
	return license.Claims, err
}

// ActivateSigned is like Activate but also retains the response for offline use.
func (client KeyClient) ActivateSigned(token string, args KeyActivateArguments) (SignedLicense, error) {
	return client.request("Activate", token, args.ProductId, args.Key, url.Values{
		"MachineCode":          {args.MachineCode},
		"FieldsToReturn":       {strconv.Itoa(args.FieldsToReturn)},
		"FloatingTimeInterval": {strconv.Itoa(args.FloatingTimeInterval)},
		"MaxOverdraft":         {strconv.Itoa(args.MaxOverdraft)},
	})
}

// GetKey returns verified claims without activating a machine.
func (client KeyClient) GetKey(token string, productID int, licenseKey string) (json.RawMessage, error) {
	license, err := client.GetKeySigned(token, productID, licenseKey)
	return license.Claims, err
}

// GetKeySigned is like GetKey but also retains the response for offline use.
func (client KeyClient) GetKeySigned(token string, productID int, licenseKey string) (SignedLicense, error) {
	return client.request("GetKey", token, productID, licenseKey, url.Values{})
}

func (client KeyClient) signingAlgorithm() string {
	if client.SignatureAlgorithm != "" {
		return client.SignatureAlgorithm
	}
	keyText := strings.TrimLeftFunc(client.PublicKey, func(r rune) bool {
		return r == '\uFEFF' || unicode.IsSpace(r)
	})
	if strings.HasPrefix(keyText, "<") {
		return "rsa"
	}
	return "ml-dsa-44"
}

func (client KeyClient) request(action, token string, productID int, licenseKey string, parameters url.Values) (SignedLicense, error) {
	serverURL := client.ServerURL
	if serverURL == "" {
		serverURL = "https://api.cryptolens.io"
	}
	address, err := url.Parse(serverURL)
	if err != nil || (address.Scheme != "https" && address.Scheme != "http") || address.Hostname() == "" ||
		address.User != nil || address.RawQuery != "" || address.Fragment != "" {
		return SignedLicense{}, errors.New("supply an HTTP or HTTPS License Server base URL")
	}

	parameters.Set("token", token)
	parameters.Set("ProductId", strconv.Itoa(productID))
	parameters.Set("Key", licenseKey)

	switch client.signingAlgorithm() {
	case "rsa":
		if _, err := parseRSAPublicKey(client.PublicKey); err != nil {
			return SignedLicense{}, err
		}
		parameters.Set("Sign", "true")
		parameters.Set("SignMethod", "1")
		parameters.Set("ModelVersion", "3")
	case "ml-dsa-44":
		if _, _, err := parseMLDSA44PublicKey([]byte(client.PublicKey)); err != nil {
			return SignedLicense{}, err
		}
		parameters.Set("LicenseFormat", LocalMLDSALicenseFormat)
	default:
		return SignedLicense{}, errors.New("unknown license signature algorithm")
	}

	body, err := postHostedMLDSA(strings.TrimRight(serverURL, "/")+"/api/key/"+action, parameters, hostedMLDSATimeout)
	if err != nil {
		return SignedLicense{}, err
	}
	claims, err := client.VerifySavedLicense(body, productID, licenseKey)
	if err != nil {
		return SignedLicense{}, err
	}
	return SignedLicense{Claims: claims, response: body}, nil
}

// VerifySavedLicense verifies a signed response against the trusted key and expected
// product and license key. It makes no network request. The caller checks freshness,
// blocking, expiry, machine binding and floating leases as applicable.
func (client KeyClient) VerifySavedLicense(data []byte, productID int, licenseKey string) (json.RawMessage, error) {
	if len(data) > maxHostedMLDSAResponseBytes {
		return nil, errors.New("the signed license exceeds 8 MiB")
	}

	switch client.signingAlgorithm() {
	case "ml-dsa-44":
		return VerifyLocalMLDSALicense(data, []byte(client.PublicKey), productID, licenseKey)
	case "rsa":
		license, err := KeyFromBytes(data)
		if err != nil {
			return nil, err
		}
		if !license.HasValidSignature(client.PublicKey) || license.ProductId != productID || !licenseKeysMatch(license.Key, licenseKey) {
			return nil, errors.New("the signed RSA license is invalid or does not match the request")
		}
		return json.RawMessage(license.licenseKeyBytes), nil
	default:
		return nil, errors.New("unknown license signature algorithm")
	}
}

// Fold ASCII letters only. Preserve punctuation and the original signed claims.
func licenseKeysMatch(signed, requested string) bool {
	if len(signed) != len(requested) {
		return false
	}
	lower := func(c byte) byte {
		if c >= 'A' && c <= 'Z' {
			return c + ('a' - 'A')
		}
		return c
	}
	for i := 0; i < len(signed); i++ {
		if lower(signed[i]) != lower(requested[i]) {
			return false
		}
	}
	return true
}
