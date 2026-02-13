package cmd

import (
	"encoding/binary"
	"fmt"
	"os"

	"senc/crypto"

	"github.com/spf13/cobra"
)

var encryptCmd = &cobra.Command{
	Use:   "encrypt [input] [public.pem] [output]",
	Short: "Encrypt a file",
	Args:  cobra.ExactArgs(3),
	RunE: func(cmd *cobra.Command, args []string) error {

		input := args[0]
		pubKeyPath := args[1]
		output := args[2]

		sym := &crypto.AESCipher{}
		asym := &crypto.RSACipher{}

		pubBytes, err := os.ReadFile(pubKeyPath)
		if err != nil {
			return err
		}

		in, err := os.Open(input)
		if err != nil {
			return err
		}
		defer in.Close()

		out, err := os.Create(output)
		if err != nil {
			return err
		}
		defer out.Close()

		symKey, err := sym.GenerateKey()
		if err != nil {
			return err
		}

		encryptedKey, err := asym.EncryptKey(pubBytes, symKey)
		if err != nil {
			return err
		}

		// write key length + encrypted key
		if err := binary.Write(out, binary.BigEndian, uint32(len(encryptedKey))); err != nil {
			return err
		}
		if _, err := out.Write(encryptedKey); err != nil {
			return err
		}

		if err := sym.EncryptStream(symKey, in, out); err != nil {
			return err
		}

		fmt.Println("Encrypted successfully")
		return nil
	},
}

func init() {
	rootCmd.AddCommand(encryptCmd)
}
