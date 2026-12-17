# Cryptolens Licensing for Go

Use this SDK to activate a license key, retrieve its current settings or verify a saved license offline.

```sh
go get github.com/Cryptolens/cryptolens-golang/cryptolens
```

## Activate a license

With Go 1.27 or later, `KeyClient` selects RSA or ML-DSA-44 from the public key you supply. If you use an earlier version of Go, see [Existing RSA applications](#existing-rsa-applications).

1. Copy your product ID and a test license key from the [product page](https://app.cryptolens.io/Product).
2. Create an [access token](https://app.cryptolens.io/User/AccessToken) with **Activate** permission. If you restrict the fields returned by the API, include the license key.
3. Copy your **RSA public key** (XML) from [QuickStart](https://app.cryptolens.io/docs/api/v3/QuickStart) or your **ML-DSA Publisher Public Key** from [Account Security → License Signing Keys](https://app.cryptolens.io/Security#license-signing-keys). For ML-DSA-44, you can use the single line of Base64 or a public key in PEM format.

```go
package main

import (
	"encoding/json"
	"fmt"
	"log"

	"github.com/Cryptolens/cryptolens-golang/cryptolens"
)

func main() {
	client := cryptolens.KeyClient{PublicKey: "YOUR_PUBLIC_KEY"}
	token := "YOUR_ACCESS_TOKEN"
	args := cryptolens.KeyActivateArguments{
		ProductId:   3646,
		Key:         "MPDWY-PQAOW-FKSCH-SGAAU",
		MachineCode: "289jf2afs3",
	}

	claims, err := client.Activate(token, args)
	if err != nil {
		log.Fatal(err)
	}
	showFeatures(claims)
}

func showFeatures(claims json.RawMessage) {
	var license struct {
		Block bool
		F1    bool
	}
	if err := json.Unmarshal(claims, &license); err != nil {
		log.Fatal(err)
	}
	if license.Block {
		log.Fatal("This license is blocked.")
	}
	// Check any expiry and machine restrictions your application uses here.
	if license.F1 {
		fmt.Println("Welcome to the Pro version!")
	}
}
```

Replace the example values with your own. If you lock licenses to devices, use a stable [machine code](https://help.cryptolens.io/faq#machine-code-generation) for each device.

The SDK verifies the signature and checks that the product ID and license key match your request. It ignores differences in ASCII letter case and returns the original signed claims as JSON. Before enabling a feature, check the license's `Block` flag, feature flags and any expiry, machine or floating lease rules that apply to your application.

To retrieve the license without activating a machine, give your access token **GetKey** permission and use `client.GetKey(token, args.ProductId, args.Key)`.

## Save a license for offline use

If your application needs to work offline, use `ActivateSigned` in place of `Activate`. This activates the machine once and gives you both the verified claims in `license.Claims` and the original signed response. `GetKeySigned` does the same for a lookup.

The following snippets use the same `client`, `token` and `args` as above and the Go `os` package.

```go
license, err := client.ActivateSigned(token, args)
if err != nil {
	log.Fatal(err)
}

// Save the signed response so the SDK can verify it again on the next launch.
data, err := license.ToBytes()
if err != nil {
	log.Fatal(err)
}
if err := os.WriteFile("license.skm", data, 0600); err != nil {
	log.Fatal(err)
}
```

On the next launch, supply the public key, product ID and license key your application expects. `VerifySavedLicense` works offline with either signature algorithm.

```go
data, err := os.ReadFile("license.skm")
if err != nil {
	log.Fatal(err)
}
claims, err := client.VerifySavedLicense(data, args.ProductId, args.Key)
if err != nil {
	log.Fatal(err)
}
// Check the signed claims, including how recently the license was signed.
showFeatures(claims)
```

A saved license cannot tell you about changes made after it was signed. Decide how long you will accept it before requiring an online check.

For downloaded ML-DSA activation files, you can also use `cryptolens.VerifyMLDSAActivationFile(path, publicKeyBytes, productID, key)`. The file loader and the configured client accept responses up to 8 MiB.

## License Server

Set `client.ServerURL` to the base URL of your [License Server](https://github.com/Cryptolens/license-server), for example `https://licenses.example.com:8080`. Use the server's response public key for licenses it signs locally. Use the publisher public key when the server forwards a license signed by Devolens.

`KeyClient` requests `LicenseFormat=MLDsaV1` for ML-DSA-44 and uses a 30-second timeout for both algorithms. You can set `SignatureAlgorithm` to `"rsa"` or `"ml-dsa-44"` to require a specific algorithm. The lower-level helpers `KeyActivateMLDSA`, `KeyGetKeyMLDSA` and `VerifyLocalMLDSALicense` remain available for ML-DSA-44.

## Existing RSA applications

You can keep using `KeyActivate`, `HasValidSignature`, `ToBytes` and `KeyFromBytes` on older Go versions. See the [activation example](examples/example_activate/main.go) and [offline example](examples/example_offline/main.go).
