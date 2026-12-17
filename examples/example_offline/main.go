//go:build go1.27
// +build go1.27

package main

import (
	"fmt"
	"log"
	"os"

	key "github.com/Cryptolens/cryptolens-golang/cryptolens"
)

func main() {
	token := "YOUR_ACCESS_TOKEN"
	publicKey := "YOUR_PUBLIC_KEY"

	args := key.ActivateModel{
		ProductId:   3646,
		Key:         "YOUR_LICENSE_KEY",
		MachineCode: "YOUR_MACHINE_CODE",
	}

	var license key.LicenseKey
	data, err := os.ReadFile("license.skm")
	switch {
	case err == nil:
		// On later launches, verify the saved license without an API call.
		license, err = key.LoadFromBytes(data, args.ProductId, args.Key, publicKey)
		if err != nil {
			log.Fatal(err)
		}
	case os.IsNotExist(err):
		// Activate once and save the signed response.
		license, err = key.Activate(token, args, publicKey)
		if err != nil {
			log.Fatal(err)
		}
		data, err = license.ToBytes()
		if err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile("license.skm", data, 0600); err != nil {
			log.Fatal(err)
		}
	default:
		log.Fatal(err)
	}

	if license.F1 {
		fmt.Println("Welcome to the Pro version!")
	} else {
		fmt.Println("Welcome!")
	}
}
