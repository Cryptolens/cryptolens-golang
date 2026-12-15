//go:build go1.27
// +build go1.27

package cryptolens

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

const signingFixtureClaims = `{"ProductId":7,"Key":"BOM-FIXTURE"}`

func TestConfiguredKeyWithBOMPrefixedRSAXML(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(signingFixtureClaims))
	signed, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.StdEncoding.EncodeToString
	publicKey := "\uFEFF\n<RSAKeyValue><Modulus>" + encode(key.N.Bytes()) +
		"</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>"
	response := fmt.Sprintf(`{"result":0,"licenseKey":%q,"signature":%q}`, encode([]byte(signingFixtureClaims)), encode(signed))

	checkConfiguredSigningRequests(t, publicKey, "", response)
	license, err := KeyFromBytes([]byte(response))
	if err != nil || !license.HasValidSignature(publicKey) {
		t.Fatalf("offline RSA verification failed: %v", err)
	}
}

func TestConfiguredKeyWithMLDSA(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	keyID := sha256.Sum256(der)
	payload := []byte(fmt.Sprintf(`{"format":"MLDsaV1","algorithm":"ML-DSA-44","keyId":%q,"license":%s}`,
		hex.EncodeToString(keyID[:]), signingFixtureClaims))
	signed, err := key.Sign(rand.Reader, payload, nil)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.StdEncoding.EncodeToString
	publicKey := encode(der)
	response := fmt.Sprintf(`{"result":0,"signedPayload":%q,"signature":%q}`, encode(payload), encode(signed))

	checkConfiguredSigningRequests(t, publicKey, LocalMLDSALicenseFormat, response)
	path := filepath.Join(t.TempDir(), "license.skm")
	if err := os.WriteFile(path, []byte(response), 0600); err != nil {
		t.Fatal(err)
	}
	claims, err := VerifyMLDSAActivationFile(path, []byte(publicKey), 7, "BOM-FIXTURE")
	if err != nil || !bytes.Equal(claims, []byte(signingFixtureClaims)) {
		t.Fatalf("offline ML-DSA verification failed: %s (%v)", claims, err)
	}
}

func checkConfiguredSigningRequests(t *testing.T, publicKey, format, response string) {
	t.Helper()
	handler := http.NewServeMux()
	for _, path := range []string{"/api/key/Activate", "/api/key/GetKey"} {
		handler.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.FormValue("LicenseFormat") != format {
				t.Errorf("unexpected signing request to %s: method %s, format %q",
					r.URL.Path, r.Method, r.FormValue("LicenseFormat"))
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			fmt.Fprint(w, response)
		})
	}
	server := httptest.NewServer(handler)
	defer server.Close()

	client := KeyClient{PublicKey: publicKey, ServerURL: server.URL}
	activated, err := client.Activate("fixture", KeyActivateArguments{ProductId: 7, Key: "BOM-FIXTURE", MachineCode: "device"})
	if err != nil || !bytes.Equal(activated, []byte(signingFixtureClaims)) {
		t.Fatalf("Activate: %s (%v)", activated, err)
	}
	retrieved, err := client.GetKey("fixture", 7, "BOM-FIXTURE")
	if err != nil || !bytes.Equal(retrieved, []byte(signingFixtureClaims)) {
		t.Fatalf("GetKey: %s (%v)", retrieved, err)
	}
}
