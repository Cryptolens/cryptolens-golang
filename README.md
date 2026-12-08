# Cryptolens Licensing for Golang

This library serves to simplify communication with Cryptolens Web API (https://app.cryptolens.io/docs/api).

> **Note**: an updated version of the library (with support for offline activation) can be found in the [go_mod branch](https://github.com/cryptolens/cryptolens-golang/tree/go_mod).

In order to get started with the library, start by

```
go get github.com/Cryptolens/cryptolens-golang/cryptolens
```

Now we can use the library in our code. A working example of the following can be found
in the `examples/example_activate` directory.

We start by importing the library with:

```golang
import "github.com/Cryptolens/cryptolens-golang/cryptolens"
```

Now we can activate a license key as follows:

```golang
token := "WyI0NjUiLCJBWTBGTlQwZm9WV0FyVnZzMEV1Mm9LOHJmRDZ1SjF0Vk52WTU0VzB2Il0="
publicKey := "<RSAKeyValue><Modulus>khbyu3/vAEBHi339fTuo2nUaQgSTBj0jvpt5xnLTTF35FLkGI+5Z3wiKfnvQiCLf+5s4r8JB/Uic/i6/iNjPMILlFeE0N6XZ+2pkgwRkfMOcx6eoewypTPUoPpzuAINJxJRpHym3V6ZJZ1UfYvzRcQBD/lBeAYrvhpCwukQMkGushKsOS6U+d+2C9ZNeP+U+uwuv/xu8YBCBAgGb8YdNojcGzM4SbCtwvJ0fuOfmCWZvUoiumfE4x7rAhp1pa9OEbUe0a5HL+1v7+JLBgkNZ7Z2biiHaM6za7GjHCXU8rojatEQER+MpgDuQV3ZPx8RKRdiJgPnz9ApBHFYDHLDzDw==</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>"

licenseKey, err := cryptolens.KeyActivate(token, cryptolens.KeyActivateArguments{
	ProductId:   3646,
	Key:         "MPDWY-PQAOW-FKSCH-SGAAU",
	MachineCode: "289jf2afs3",
})
if err != nil || !licenseKey.HasValidSignature(publicKey) {
	fmt.Println("License key activation failed!")
	return
}
```

In order to use the code above with your account on cryptolens.io you need to change the
constants as follows:

 1. The `token` need to be changed to a valid access token for your account. Access tokens can be created at
    https://app.cryptolens.io/User/AccessToken/. In order to be able to use the `KeyActivate()` function
    the token needs to have the `Activate` scope.
 2. The correct value for `publicKey` for your account can be found when logged in on Cryptolens.io from
    the menu in the top-right corner ("Hello <username>!") and then *Security Settings*. Copy paste the
    value from the *Public key* field.
 3. The `ProductId` can be found at the page for the corresponding product at https://app.cryptolens.io/Product.
 4. The `Key` is the license key string, and would in most cases be entered by the user of the application
    in some application dependent manner.
 5. The `MachineCode` is an optional argument allowing you to provide an identifier for which
    device the application is running on, or something with a similar purpuse. You can read more about the ways it can be computed in [this article](https://help.cryptolens.io/faq/index#machine-code-generation).

Finally, additional properties of the license key can be checked if desired:

```golang
fmt.Printf("License key for product with id: %d\n", licenseKey.ProductId)

if time.Now().After(licenseKey.Expires) {
	fmt.Println("License key has expired")
	return
}

if licenseKey.F1 {
	fmt.Println("Welcome! Pro version enabled!")
} else {
	fmt.Println("Welcome!")
}
```

## Examples

* [Key verification example](https://github.com/Cryptolens/cryptolens-golang/blob/master/examples/example_activate/main.go)
* [Offline verification example](https://github.com/Cryptolens/cryptolens-golang/blob/master/examples/example_offline/main.go)

## Devolens License Server ML-DSA pilot

With Go 1.27 or later, use `VerifyLocalMLDSALicense` with the response JSON, pinned public key PEM, product ID and license key. It returns the signed license claims as JSON.

Request the pilot format from the on-premises License Server with `LicenseFormat=MLDsaV1` on the form POST to `Activate` or `GetKey`. Apply the application's machine, lease and expiry rules to the authenticated claims. Existing RSA requests use the established SDK methods.

## Hosted ML-DSA licenses

Use `KeyActivateMLDSA(token, publisherKeyPEM, args)` with `KeyActivateArguments`, or `KeyGetKeyMLDSA(token, publisherKeyPEM, productID, licenseKey)`. Both return verified JSON claims.

These methods send `LicenseFormat=MLDsaV1` to `https://api.cryptolens.io` and verify the response using your trusted publisher public key before returning claims. Use GetKey to retrieve license state without activating a device. Your application still applies its license policy to the verified claims.

### Verifying ML-DSA activation files

Call `cryptolens.VerifyMLDSAActivationFile` with the downloaded `.skm` path, the trusted publisher public key in SubjectPublicKeyInfo PEM, the expected product ID, and the expected license key. The file loader accepts files up to 8 MiB and returns the verified license claims.

For a response signed by a local License Server, use `cryptolens.VerifyLocalMLDSALicense` with the trusted License Server response public key. If the server forwards a hosted response, verify it with the trusted publisher public key. Apply the application's expiry, machine, and lease rules to the authenticated claims.

## ML-DSA delegated login

With Go 1.27 or newer, use `BeginMLDSADelegatedLogin(parentToken, machineCode, appName, expires)`. Open its URL in the user's browser, then call the returned completion function with a context. An empty token and no error means approval is pending. Call `GetDelegatedLicensesMLDSA(ctx, token, publisherPEM, machineCode)` with the pinned publisher key.

Use a parent token authorized for delegated login. The approval opens in the user's browser, and only the requested GetLicenseKeys scope is included. The verified collection covers the license claims, authorized machines, and signing time. Existing RSA licensing calls keep their current behavior.


## ML-KEM offline usage uploads

Use Go 1.24 or newer. Call `CreateOfflineUsageMLKEMUpload(pemBytes, productID, licenseKey, batchID, []OfflineUsageEntry{{DataObjectID: 123, Increment: 2}})`, then `UploadOfflineUsageMLKEM(ctx, token, upload)`.

Copy the offline usage encryption public key from the Devolens Security page. Use a new nonzero UUID for each batch of 1 to 1000 counter updates and keep the prepared upload for retries. Each entry contains a data object ID and a signed increment. Uploads go to the hosted API over HTTPS and require a token with the applicable increment or decrement scope. Check the API result and retain the batch until Devolens confirms success.
