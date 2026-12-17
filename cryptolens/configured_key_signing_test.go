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
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

const signingFixtureClaims = `{"ProductId":7,"Key":"BOM-FIXTURE","F1":true,"Expires":1893456000}`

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
	response := fmt.Sprintf(`{"result":0,"message":"Activated.","licenseKey":%q,"signature":%q}`, encode([]byte(signingFixtureClaims)), encode(signed))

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
	response := fmt.Sprintf(`{"result":0,"message":"Activated.","signedPayload":%q,"signature":%q}`, encode(payload), encode(signed))

	checkConfiguredSigningRequests(t, publicKey, LocalMLDSALicenseFormat, response)
	path := filepath.Join(t.TempDir(), "license.skm")
	if err := os.WriteFile(path, []byte(response), 0600); err != nil {
		t.Fatal(err)
	}
	claims, err := VerifyMLDSAActivationFile(path, []byte(publicKey), 7, "bom-Fixture")
	if err != nil || !bytes.Equal(claims, []byte(signingFixtureClaims)) {
		t.Fatalf("offline ML-DSA verification failed: %s (%v)", claims, err)
	}
}

func TestInvalidSigningKeysDoNotSendActivation(t *testing.T) {
	var requests atomic.Int32
	countRequest := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	})
	server := httptest.NewServer(countRequest)
	defer server.Close()

	args := KeyActivateArguments{ProductId: 7, Key: "BOM-FIXTURE", MachineCode: "device"}
	for _, algorithm := range []string{"", "rsa", "ml-dsa-44"} {
		client := KeyClient{PublicKey: "invalid-key", SignatureAlgorithm: algorithm, ServerURL: server.URL}
		if _, err := client.Activate("fixture", args); err == nil {
			t.Fatalf("Activate accepted an invalid key for algorithm %q", algorithm)
		}
	}
	// Well-formed XML with a 512-bit modulus used to pass preflight validation.
	modulus := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, 64))
	tooSmall := "<RSAKeyValue><Modulus>" + modulus + "</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>"
	for _, algorithm := range []string{"", "rsa"} {
		client := KeyClient{PublicKey: tooSmall, SignatureAlgorithm: algorithm, ServerURL: server.URL}
		if _, err := client.Activate("fixture", args); err == nil {
			t.Fatal("Activate accepted an undersized RSA key")
		}
		if _, err := client.GetKey("fixture", args.ProductId, args.Key); err == nil {
			t.Fatal("GetKey accepted an undersized RSA key")
		}
	}
	if requests.Load() != 0 {
		t.Fatalf("invalid signing keys sent %d requests", requests.Load())
	}
}

func TestLegacyActivationError(t *testing.T) {
	const blocked = "The key is blocked and cannot be accessed."
	recorder := httptest.NewRecorder()
	fmt.Fprintf(recorder, `{"result":1,"message":%q}`, blocked)
	response := recorder.Result()
	defer response.Body.Close()

	if _, err := decodeActivateResponse(response); err == nil || err.Error() != blocked {
		t.Fatalf("legacy activation: got %v, want %q", err, blocked)
	}
}

func checkLicenseRequestErrors(t *testing.T, publicKey string) {
	t.Helper()
	const blocked = "The key is blocked and cannot be accessed."
	const limit = "Cannot activate the new device as the limit has been reached."

	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"blocked", 200, fmt.Sprintf(`{"result":1,"message":%q}`, blocked), blocked},
		{"activation limit", 200, fmt.Sprintf(`{"Result":1,"Message":%q}`, limit), limit},
		{"missing message", 200, `{"result":1}`, "license request failed"},
		{"empty message", 200, `{"result":1,"message":" "}`, "license request failed"},
		{"access denied", 403, `{"result":1,"message":"Access denied."}`, "hosted license request failed with HTTP 403: Access denied."},
		{"gateway error", 502, "<html>Bad gateway</html>", "hosted license request failed with HTTP 502"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer server.Close()

			client := KeyClient{PublicKey: publicKey, ServerURL: server.URL}
			args := KeyActivateArguments{ProductId: 7, Key: "BOM-FIXTURE", MachineCode: "device"}
			claims, err := client.Activate("fixture", args)
			if err == nil || err.Error() != tc.want || claims != nil {
				t.Fatalf("Activate: got claims %s, error %v, want %q", claims, err, tc.want)
			}
		})
	}
}

func checkConfiguredSigningRequests(t *testing.T, publicKey, format, response string) {
	t.Helper()
	checkLicenseRequestErrors(t, publicKey)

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
	args := KeyActivateArguments{ProductId: 7, Key: "bom-Fixture", MachineCode: "device"}
	activated, err := client.Activate("fixture", args)
	if err != nil || !bytes.Equal(activated, []byte(signingFixtureClaims)) {
		t.Fatalf("Activate: %s (%v)", activated, err)
	}
	retrieved, err := client.GetKey("fixture", args.ProductId, args.Key)
	if err != nil || !bytes.Equal(retrieved, []byte(signingFixtureClaims)) {
		t.Fatalf("GetKey: %s (%v)", retrieved, err)
	}

	fromActivation, err := client.ActivateSigned("fixture", args)
	if err != nil {
		t.Fatal(err)
	}
	fromLookup, err := client.GetKeySigned("fixture", args.ProductId, args.Key)
	if err != nil {
		t.Fatal(err)
	}

	// Offline verification must still work when the server is unavailable.
	server.Close()
	t.Run("typed license", func(t *testing.T) {
		checkTypedLicense(t, publicKey, format, response)
	})
	for _, license := range []SignedLicense{fromActivation, fromLookup} {
		checkOfflineLicense(t, client, license, response)
	}
}

// Intercept the hosted API calls in this non-parallel subtest. No fixture
// requests, including unexpected ones, should reach the network.
type fixtureTransport func(*http.Request) (*http.Response, error)

func (f fixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func checkTypedLicense(t *testing.T, publicKey, format, response string) {
	t.Helper()
	previous := http.DefaultClient
	t.Cleanup(func() { http.DefaultClient = previous })

	args := ActivateModel{ProductId: 7, Key: "bom-Fixture", MachineCode: "device"}
	wantPath := "/api/key/Activate"
	body := response
	http.DefaultClient = &http.Client{Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		if r.URL.Path != wantPath || r.FormValue("ProductId") != "7" || r.FormValue("Key") != args.Key ||
			r.FormValue("LicenseFormat") != format || r.FormValue("token") != "fixture" {
			t.Fatalf("unexpected request to %s", r.URL.Path)
		}
		if format == "" && (r.FormValue("Sign") != "true" || r.FormValue("SignMethod") != "1") {
			t.Fatal("expected a signed RSA response to be requested")
		}
		if wantPath == "/api/key/Activate" && r.FormValue("MachineCode") != args.MachineCode {
			t.Fatal("activation omitted the machine code")
		}
		w := httptest.NewRecorder()
		w.WriteString(body)
		return w.Result(), nil
	})}

	activated, err := Activate("fixture", args, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	wantPath = "/api/key/GetKey"
	retrieved, err := GetKey("fixture", args.ProductId, args.Key, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	wantPath = ""
	input := []byte(response)
	loaded, err := LoadFromBytes(input, args.ProductId, args.Key, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	input[0] = '!'

	for _, license := range []LicenseKey{activated, retrieved, loaded} {
		if !license.F1 || license.Key != "BOM-FIXTURE" || license.ProductId != 7 || license.Expires.Unix() != 1893456000 {
			t.Fatal("license fields were not decoded from the verified claims")
		}
		if !license.HasValidSignature(publicKey) || license.HasValidSignature("invalid") {
			t.Fatal("unexpected signature check result")
		}
		license.F1 = false
		data, err := license.ToBytes()
		if err != nil || string(data) != response {
			t.Fatalf("could not save the original signed license: %v", err)
		}
		data[0] = '!'
		again, err := license.ToBytes()
		if err != nil || string(again) != response {
			t.Fatal("changing the saved bytes affected the original response")
		}
	}

	if _, err := LoadFromBytes([]byte(response), 8, args.Key, publicKey); err == nil {
		t.Fatal("accepted a different product")
	}
	if _, err := LoadFromBytes([]byte(response), 7, "another-key", publicKey); err == nil {
		t.Fatal("accepted a different license key")
	}
	if _, err := LoadFromBytes([]byte(signingFixtureClaims), 7, args.Key, publicKey); err == nil {
		t.Fatal("accepted unsigned claims")
	}

	wantPath = "/api/key/Activate"
	body = `{"result":1,"message":"The key is blocked and cannot be accessed."}`
	if _, err := Activate("fixture", args, publicKey); err == nil || err.Error() != "The key is blocked and cannot be accessed." {
		t.Fatalf("lost activation error: %v", err)
	}
}

func checkOfflineLicense(t *testing.T, client KeyClient, license SignedLicense, response string) {
	t.Helper()
	if string(license.Claims) != signingFixtureClaims {
		t.Fatalf("unexpected claims: %s", license.Claims)
	}
	if _, err := client.VerifySavedLicense(license.Claims, 7, "BOM-FIXTURE"); err == nil {
		t.Fatal("unsigned claims accepted as a saved license")
	}

	license.Claims[0] = '!'
	saved, err := license.ToBytes()
	if err != nil || string(saved) != response {
		t.Fatalf("the original signed response was not preserved: %v", err)
	}
	claims, err := client.VerifySavedLicense(saved, 7, "Bom-FiXtUrE")
	if err != nil || string(claims) != signingFixtureClaims {
		t.Fatalf("offline verification: %s (%v)", claims, err)
	}
	if _, err := client.VerifySavedLicense(saved, 8, "BOM-FIXTURE"); err == nil {
		t.Fatal("accepted a license for another product")
	}
	if _, err := client.VerifySavedLicense(saved, 7, "BOM-FIXTURX"); err == nil {
		t.Fatal("accepted a different license key")
	}

	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(saved, &envelope); err != nil {
		t.Fatal(err)
	}
	var encoded string
	if err := json.Unmarshal(envelope["signature"], &encoded); err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(sig) == 0 {
		t.Fatalf("invalid signature in test fixture: %v", err)
	}
	sig[0] ^= 1
	envelope["signature"], err = json.Marshal(sig)
	if err != nil {
		t.Fatal(err)
	}
	tampered, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.VerifySavedLicense(tampered, 7, "BOM-FIXTURE"); err == nil {
		t.Fatal("accepted a changed signature")
	}
	if _, err := LoadFromBytes(tampered, 7, "BOM-FIXTURE", client.PublicKey); err == nil {
		t.Fatal("LoadFromBytes accepted a changed signature")
	}

	saved[0] = '!'
	again, err := license.ToBytes()
	if err != nil || string(again) != response {
		t.Fatalf("caller changed the stored response: %v", err)
	}
}

func TestLicenseKeyComparisonOnlyIgnoresASCIICase(t *testing.T) {
	if !licenseKeysMatch("AB-12-cD", "ab-12-Cd") {
		t.Fatal("case-only difference rejected")
	}
	for _, different := range []string{"AB12-CD", " AB-12-CD", "AB-12-CD ", "AB_12-CD"} {
		if licenseKeysMatch("AB-12-CD", different) {
			t.Fatalf("unexpected match for %q", different)
		}
	}
	if licenseKeysMatch("K", "\u212a") || licenseKeysMatch("Ä", "ä") {
		t.Fatal("non-ASCII characters must match exactly")
	}
}
