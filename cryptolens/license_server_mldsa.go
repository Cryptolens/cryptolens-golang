//go:build go1.27
// +build go1.27

package cryptolens

import (
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"unicode/utf8"
)

// LocalMLDSALicenseFormat requests a local ML-DSA-44 response.
const LocalMLDSALicenseFormat = "MLDsaV1"

// VerifyLocalMLDSALicense returns signed claims after verifying the pinned server key and license identity.
// The application must enforce its own machine, expiry and lease rules.
func VerifyLocalMLDSALicense(responseJSON, trustedPublicKeyPEM []byte, productID int, licenseKey string) (json.RawMessage, error) {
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
	block, _ := pem.Decode(trustedPublicKeyPEM)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("a trusted ML-DSA-44 public key is required")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	publicKey, ok := key.(*mldsa.PublicKey)
	if !ok || publicKey.Parameters() != mldsa.MLDSA44() || len(signature) != mldsa.MLDSA44SignatureSize {
		return nil, errors.New("a trusted ML-DSA-44 public key is required")
	}
	if err := mldsa.Verify(publicKey, payload, signature, nil); err != nil {
		return nil, err
	}

	var signed struct {
		Format    string
		Algorithm string
		KeyID     string
		License   json.RawMessage
	}
	if !utf8.Valid(payload) {
		return nil, errors.New("invalid UTF-8 in the signed license")
	}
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
	digest := sha256.Sum256(block.Bytes)
	if signed.Format != LocalMLDSALicenseFormat || signed.Algorithm != "ML-DSA-44" ||
		signed.KeyID != hex.EncodeToString(digest[:]) || identity.ProductID == nil || *identity.ProductID != productID ||
		identity.Key == nil || *identity.Key != licenseKey {
		return nil, errors.New("signed license claims do not match the request")
	}
	return signed.License, nil
}
