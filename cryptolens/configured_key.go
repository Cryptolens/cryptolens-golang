//go:build go1.27
// +build go1.27

package cryptolens

import (
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
)

// KeyClient selects a trusted public key and signature algorithm for Activate and GetKey.
// The zero value of SignatureAlgorithm selects RSA and the default endpoint is the hosted API.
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
	switch client.SignatureAlgorithm {
	case "", "rsa":
		parameters.Set("Sign", "true")
		parameters.Set("SignMethod", "1")
		parameters.Set("ModelVersion", "3")
	case "ml-dsa-44":
		parameters.Set("LicenseFormat", LocalMLDSALicenseFormat)
	default:
		return nil, errors.New("unknown license signature algorithm")
	}

	body, err := postHostedMLDSA(strings.TrimRight(serverURL, "/")+"/api/key/"+action, parameters, hostedMLDSATimeout)
	if err != nil {
		return nil, err
	}
	if client.SignatureAlgorithm == "ml-dsa-44" {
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
