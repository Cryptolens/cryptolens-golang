//go:build go1.27
// +build go1.27

package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"

	"github.com/Cryptolens/cryptolens-golang/cryptolens"
)

func main() {
	client := cryptolens.KeyClient{PublicKey: "YOUR_PUBLIC_KEY"}
	args := cryptolens.KeyActivateArguments{
		ProductId:   3646,
		Key:         "YOUR_LICENSE_KEY",
		MachineCode: "YOUR_MACHINE_CODE",
	}

	claims, err := loadLicense(client, args)
	if err != nil {
		log.Fatal(err)
	}
	showFeatures(claims)
}

func loadLicense(client cryptolens.KeyClient, args cryptolens.KeyActivateArguments) (json.RawMessage, error) {
	const path = "license.skm"

	// Only activate online if there is no saved license yet.
	data, err := os.ReadFile(path)
	if err == nil {
		return client.VerifySavedLicense(data, args.ProductId, args.Key)
	}
	if !os.IsNotExist(err) {
		return nil, err
	}

	license, err := client.ActivateSigned("YOUR_ACCESS_TOKEN", args)
	if err != nil {
		return nil, err
	}

	// Save the signed response so it can be verified on the next launch.
	data, err = license.ToBytes()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		return nil, err
	}
	return license.Claims, nil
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
