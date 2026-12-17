//go:build go1.27
// +build go1.27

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
