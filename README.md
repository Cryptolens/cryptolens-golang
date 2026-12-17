# Cryptolens Licensing for Go

With Go 1.27 or later, the SDK selects RSA or ML-DSA-44 based on your public key. [Earlier versions of Go](#earlier-versions-of-go) support RSA.

Run the following command in your Go module.

```sh
go get github.com/Cryptolens/cryptolens-golang/cryptolens@latest
```

To try a change before it is merged, replace `@latest` with `@` followed by the commit hash.

## Activate a license

1. Copy your product ID and a license key from the [product page](https://app.cryptolens.io/Product).
2. Create an [access token](https://app.cryptolens.io/User/AccessToken) with **Activate** permission. If you limit the fields returned, include the license key.
3. Copy your **RSA public key** from [QuickStart](https://app.cryptolens.io/docs/api/v3/QuickStart) or the one-line **ML-DSA Publisher Public Key** from [Account Security → License Signing Keys](https://app.cryptolens.io/Security#license-signing-keys).

In this [example](examples/example_activate/main.go), Feature 1 unlocks the Pro version. Replace the sample values with your own. For device-locked licenses, use a stable [machine code](https://help.cryptolens.io/faq#machine-code-generation) for each device.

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
		Key:         "YOUR_LICENSE_KEY",
		MachineCode: "YOUR_MACHINE_CODE",
	}

	claims, err := client.Activate(token, args)
	if err != nil {
		log.Fatal(err)
	}
	showFeatures(claims)
}

func showFeatures(claims json.RawMessage) {
	var license struct{ F1 bool }
	if err := json.Unmarshal(claims, &license); err != nil {
		log.Fatal(err)
	}

	if license.F1 {
		fmt.Println("Welcome to the Pro version!")
	} else {
		fmt.Println("Welcome!")
	}
}
```

`Activate` rejects blocked keys. The SDK verifies the signature, product ID and license key. Add expiry, machine or floating license checks as needed.

To look up a license without activating it, give your token **Get Key** permission and call `client.GetKey(token, args.ProductId, args.Key)`. A lookup can return a blocked license.

## Offline verification

To save a license for offline use, replace the call to `Activate` and the rest of `main` with the following code. Add `"os"` to your imports.

```go
license, err := client.ActivateSigned(token, args)
if err != nil {
	log.Fatal(err)
}

// Save the signed response so it can be verified on the next launch.
data, err := license.ToBytes()
if err != nil {
	log.Fatal(err)
}
if err := os.WriteFile("license.skm", data, 0600); err != nil {
	log.Fatal(err)
}
showFeatures(license.Claims)
```

On later runs, keep the same `client` and `args` and use the following code instead. Remove the `token` declaration since this step runs offline.

```go
data, err := os.ReadFile("license.skm")
if err != nil {
	log.Fatal(err)
}
claims, err := client.VerifySavedLicense(data, args.ProductId, args.Key)
if err != nil {
	log.Fatal(err)
}
showFeatures(claims)
```

The [offline example](examples/example_offline/main.go) activates once and reads `license.skm` on later runs. A saved file cannot reflect a later block or renewal. Choose how often your application should check online for changes.

<details>
<summary>Advanced options</summary>

- License keys match regardless of ASCII letter case. The SDK returns the original signed values.
- `KeyClient` accepts RSA public keys in XML and ML-DSA-44 public keys in Base64 or PEM. To require a specific algorithm, set `SignatureAlgorithm` to `"rsa"` or `"ml-dsa-44"`.
- Use `GetKeySigned` to save a lookup or `VerifyMLDSAActivationFile` to verify a downloaded ML-DSA activation file.
- `KeyClient` uses a 30-second request timeout. The client and file loader accept signed responses up to 8 MiB.
- For lower-level ML-DSA access, use `KeyActivateMLDSA`, `KeyGetKeyMLDSA` and `VerifyLocalMLDSALicense`.

</details>

## License Server

Set `client.ServerURL` to your [License Server](https://github.com/Cryptolens/license-server) address, for example `https://licenses.example.com:8080`. Use the server's response public key for licenses it signs locally and the publisher public key for licenses signed by Devolens.

## Earlier versions of Go

For RSA, call `KeyActivate` and check `HasValidSignature` before using the license. For offline use, save it with `ToBytes` and check `HasValidSignature` again after loading it with `KeyFromBytes`.
