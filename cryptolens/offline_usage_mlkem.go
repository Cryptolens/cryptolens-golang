//go:build go1.24
// +build go1.24

package cryptolens

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const OfflineUsageMLKEMFormat = "MLKem768Aes256GcmV1"

var offlineUsageUUID = regexp.MustCompile("^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")

// RFC 9935 SubjectPublicKeyInfo prefix for an ML-KEM-768 key with absent parameters.
var mlkem768SPKIPrefix = []byte{0x30, 0x82, 0x04, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02, 0x03, 0x82, 0x04, 0xa1, 0x00}

type OfflineUsageEntry struct {
	DataObjectID int64 `json:"dataObjectId"`
	Increment    int32 `json:"increment"`
}

type OfflineUsageUpload struct {
	ProductID  int `json:"ProductId"`
	Key        string
	DataFormat string
	Data       string
}

// CreateOfflineUsageMLKEMUpload encrypts a batch with the pinned usage key.
func CreateOfflineUsageMLKEMUpload(publicKeyPEM []byte, productID int, licenseKey, batchID string, entries []OfflineUsageEntry) (OfflineUsageUpload, error) {
	var empty OfflineUsageUpload
	if productID <= 0 || productID > 2147483647 || strings.TrimSpace(licenseKey) == "" ||
		!offlineUsageUUID.MatchString(batchID) || batchID == "00000000-0000-0000-0000-000000000000" ||
		len(entries) == 0 || len(entries) > 1000 {
		return empty, errors.New("supply a product, license, nonzero batch UUID, and 1 to 1000 entries")
	}
	for _, entry := range entries {
		if entry.DataObjectID <= 0 || entry.Increment == -2147483648 {
			return empty, errors.New("invalid usage entry")
		}
	}
	block, rest := pem.Decode(bytes.TrimSpace(publicKeyPEM))
	if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 ||
		len(block.Bytes) != len(mlkem768SPKIPrefix)+1184 || !bytes.HasPrefix(block.Bytes, mlkem768SPKIPrefix) {
		return empty, errors.New("supply an ML-KEM-768 SubjectPublicKeyInfo public key")
	}
	key, err := mlkem.NewEncapsulationKey768(block.Bytes[len(mlkem768SPKIPrefix):])
	if err != nil {
		return empty, err
	}
	document := struct {
		BatchID string              `json:"batchId"`
		Entries []OfflineUsageEntry `json:"entries"`
	}{strings.ToLower(batchID), entries}
	plaintext, err := json.Marshal(document)
	if err != nil {
		return empty, err
	}
	defer clear(plaintext)
	secret, encapsulation := key.Encapsulate()
	defer clear(secret)
	blockCipher, err := aes.NewCipher(secret)
	if err != nil {
		return empty, err
	}
	gcm, err := cipher.NewGCM(blockCipher)
	if err != nil {
		return empty, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return empty, err
	}
	envelope := append(encapsulation, nonce...)
	aad := []byte(OfflineUsageMLKEMFormat + "\n" + strconv.Itoa(productID) + "\n" + licenseKey)
	envelope = gcm.Seal(envelope, nonce, plaintext, aad)
	return OfflineUsageUpload{productID, licenseKey, OfflineUsageMLKEMFormat, base64.StdEncoding.EncodeToString(envelope)}, nil
}

// UploadOfflineUsageMLKEM posts a prepared batch. Reuse upload when retrying.
func UploadOfflineUsageMLKEM(ctx context.Context, token string, upload OfflineUsageUpload) (json.RawMessage, error) {
	if upload.DataFormat != OfflineUsageMLKEMFormat {
		return nil, errors.New("supply a prepared ML-KEM upload")
	}
	fields := url.Values{"token": {token}, "ProductId": {strconv.Itoa(upload.ProductID)}, "Key": {upload.Key},
		"DataFormat": {upload.DataFormat}, "Data": {upload.Data}}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.cryptolens.io/api/data/UploadValuesToKey", strings.NewReader(fields.Encode()))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("offline usage upload failed")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 65537))
	if err != nil {
		return nil, err
	}
	if len(body) > 65536 || !json.Valid(body) {
		return nil, errors.New("invalid offline usage response")
	}
	return body, nil
}
