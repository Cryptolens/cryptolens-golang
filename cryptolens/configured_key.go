//go:build go1.27
// +build go1.27

package cryptolens

import (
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

func (client KeyClient) Activate(token string, args KeyActivateArguments) (json.RawMessage, error) {
	return client.request("Activate", token, args.ProductId, args.Key, url.Values{
		"MachineCode":          {args.MachineCode},
		"FieldsToReturn":       {strconv.Itoa(args.FieldsToReturn)},
		"FloatingTimeInterval": {strconv.Itoa(args.FloatingTimeInterval)},
		"MaxOverdraft":         {strconv.Itoa(args.MaxOverdraft)},
	})
}

func (client KeyClient) GetKey(token string, productID int, licenseKey string) (json.RawMessage, error) {
	return client.request("GetKey", token, productID, licenseKey, url.Values{})
}

func (client KeyClient) request(action, token string, productID int, licenseKey string, parameters url.Values) (json.RawMessage, error) {
	serverURL := client.ServerURL
	if serverURL == "" {
		serverURL = "https://api.cryptolens.io"
	}
	address, err := url.Parse(serverURL)
	if err != nil || (address.Scheme != "https" && address.Scheme != "http") || address.Hostname() == "" ||
		address.User != nil || address.RawQuery != "" || address.Fragment != "" {
		return nil, errors.New("supply an HTTP or HTTPS License Server base URL")
	}

	parameters.Set("token", token)
	parameters.Set("ProductId", strconv.Itoa(productID))
	parameters.Set("Key", licenseKey)
	algorithm := client.SignatureAlgorithm
	if algorithm == "" {
		keyText := strings.TrimLeftFunc(client.PublicKey, func(r rune) bool {
			return r == '\uFEFF' || unicode.IsSpace(r)
		})
		if strings.HasPrefix(keyText, "<") {
			algorithm = "rsa"
		} else {
			algorithm = "ml-dsa-44"
		}
	}

	switch algorithm {
	case "rsa":
		if _, err := parseRSAPublicKey(client.PublicKey); err != nil {
			return nil, err
		}
		parameters.Set("Sign", "true")
		parameters.Set("SignMethod", "1")
		parameters.Set("ModelVersion", "3")
	case "ml-dsa-44":
		if _, _, err := parseMLDSA44PublicKey([]byte(client.PublicKey)); err != nil {
			return nil, err
		}
		parameters.Set("LicenseFormat", LocalMLDSALicenseFormat)
	default:
		return nil, errors.New("unknown license signature algorithm")
	}

	body, err := postHostedMLDSA(strings.TrimRight(serverURL, "/")+"/api/key/"+action, parameters, hostedMLDSATimeout)
	if err != nil {
		return nil, err
	}
	if algorithm == "ml-dsa-44" {
		return VerifyLocalMLDSALicense(body, []byte(client.PublicKey), productID, licenseKey)
	}

	license, err := KeyFromBytes(body)
	if err != nil {
		return nil, err
	}
	if !license.HasValidSignature(client.PublicKey) || license.ProductId != productID || license.Key != licenseKey {
		return nil, errors.New("the signed RSA license is invalid or does not match the request")
	}
	return json.RawMessage(license.licenseKeyBytes), nil
}
