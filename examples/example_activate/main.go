//go:build go1.27
// +build go1.27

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
