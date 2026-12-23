# Devolens Go SDK for Software Licensing

[Devolens](https://devolens.com/) (formerly Cryptolens) helps you license Go applications, services and command-line tools.

## Supported licensing models

- Activate a license for a device or look up a key without registering a device.
- Use feature flags and expiry dates to control access to paid functionality.
- Verify a saved license offline or connect to a local License Server.

[Installation](#installation) | [Activate a license](#activate-a-license) | [Offline verification](#offline-verification) | [License Server](#license-server)

## Installation

> With Go 1.27 or later, the SDK selects RSA or ML-DSA-44 based on your public key. [Earlier versions of Go](#earlier-versions-of-go) support RSA.

Run this command from your Go module.

```sh
go get github.com/Cryptolens/cryptolens-golang/cryptolens@latest
```

To try a change before it is merged, replace `@latest` with `@` followed by the commit hash.

## Activate a license

1. Copy your product ID and a license key from the [product page](https://app.cryptolens.io/Product).
2. Create an [access token](https://app.cryptolens.io/User/AccessToken) with **Activate** permission. If you use field masking, keep `Key` visible so the SDK can match it to the key you supplied.
3. Copy your **RSA public key** from [QuickStart](https://app.cryptolens.io/docs/api/v3/QuickStart) or the one-line **ML-DSA Publisher Public Key** from [Account Security → License Signing Keys](https://app.cryptolens.io/Security#license-signing-keys).

You can ship one binary for Standard and Pro customers. The [activation example](examples/example_activate/main.go) checks `license.F1` to decide which greeting to print. In your application, use the same check before running a Pro command. Replace the sample values and use a stable [machine code](https://help.cryptolens.io/faq#machine-code-generation) for each device.

```go
package main

import (
	"fmt"
	"log"

	key "github.com/Cryptolens/cryptolens-golang/cryptolens"
)

func main() {
	token := "YOUR_ACCESS_TOKEN"
	publicKey := "YOUR_PUBLIC_KEY"

	license, err := key.Activate(token, key.ActivateModel{
		ProductId:   3646,
		Key:         "YOUR_LICENSE_KEY",
		MachineCode: "YOUR_MACHINE_CODE",
	}, publicKey)
	if err != nil {
		log.Fatal(err)
	}

	if license.F1 {
		fmt.Println("Welcome to the Pro version!")
	} else {
		fmt.Println("Welcome!")
	}
}
```

`key.Activate` verifies the signature, product ID and license key. The server rejects blocked keys. Before running the command, check the expiry date and any device or floating seat restrictions you use.

## Look up a license

To retrieve a license without activating a machine, give your access token **Get Key** permission and call `key.GetKey(token, productID, licenseKey, publicKey)`. A lookup can return a blocked license.

## Offline verification

To save a license after activation, add `"os"` to your imports and use the following code inside `main`.

```go
data, err := license.ToBytes()
if err != nil {
	log.Fatal(err)
}
if err := os.WriteFile("license.skm", data, 0600); err != nil {
	log.Fatal(err)
}
```

On the next launch, read the file and verify it with the same product ID, license key and public key. You don't need an access token for this step.

```go
data, err := os.ReadFile("license.skm")
if err != nil {
	log.Fatal(err)
}
license, err := key.LoadFromBytes(data, 3646, "YOUR_LICENSE_KEY", publicKey)
if err != nil {
	log.Fatal(err)
}
if license.F1 {
	fmt.Println("Welcome to the Pro version!")
}
```

See the [complete offline example](examples/example_offline/main.go). A saved license only reflects changes made before it was signed. Decide how often your application should check online for a renewal or block.

<details>
<summary>Advanced options</summary>

- License keys match regardless of ASCII letter case. The SDK preserves the original signed values.
- The SDK accepts RSA public keys in XML and ML-DSA-44 public keys in Base64 or PEM.
- To work with raw JSON, use `key.KeyClient` with `Activate` or `GetKey`. Set `SignatureAlgorithm` to `"rsa"` or `"ml-dsa-44"` to require a specific algorithm.
- Requests time out after 30 seconds. Signed responses can be up to 8 MiB.
- The lower-level ML-DSA functions include `KeyActivateMLDSA`, `KeyGetKeyMLDSA`, `VerifyLocalMLDSALicense` and `VerifyMLDSAActivationFile`.

</details>

## Common use cases

- **Offline command-line tools.** Store the signed file in the user’s configuration directory so the tool can find it from any working directory.
- **Account pages.** Use `key.GetKey` to display renewal details without registering your web server as a customer device.

## Usage-based licensing and feature tracking

For a batch processing service, you can [charge one credit per job](https://help.cryptolens.io/licensing-models/usage-based). Store the balance in a license data object and call `Data/DecrementIntValueToKey` from the service with a lower bound of zero. Queue the job only if the debit succeeds.

To [measure feature usage](https://help.cryptolens.io/examples/data-collection), report an event such as `BatchExportCompleted` through `AI/RegisterEvent`. Both operations use the Web API separately from the Go package. Only the counter changes the balance.

## License Server

For a [License Server](https://github.com/Cryptolens/license-server), use `client := key.KeyClient{ServerURL: "https://licenses.example.com:8080", PublicKey: publicKey}` and call `client.Activate(token, args)` for the verified JSON. Use the server's response public key for licenses it signs locally and the publisher public key for licenses signed by Devolens.

## Earlier versions of Go

For RSA, call `KeyActivate` and check `HasValidSignature` before using the license. For offline use, save it with `ToBytes` and check `HasValidSignature` again after loading it with `KeyFromBytes`.

## AI-assisted integration

Use the [Devolens skills](https://help.cryptolens.io/getting-started/build-with-ai) with your coding assistant to check a license before running a Go command or load a saved license with `LoadFromBytes`. The [Devolens MCP server](https://help.cryptolens.io/getting-started/mcp) lets an assistant work with your account using the permissions you grant.
