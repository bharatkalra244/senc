package cmd

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"

	"senc/crypto"

	"github.com/spf13/cobra"
)

var decryptCmd = &cobra.Command{
	Use:   "decrypt [input] [private.pem] [output]",
	Short: "Decrypt a file",
	Args:  cobra.ExactArgs(3),
	RunE: func(cmd *cobra.Command, args []string) error {

		input := args[0]
		privKeyPath := args[1]
		output := args[2]

		sym := &crypto.AESCipher{}
		asym := &crypto.RSACipher{}

		privBytes, err := os.ReadFile(privKeyPath)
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

		var keyLen uint32
		if err := binary.Read(in, binary.BigEndian, &keyLen); err != nil {
			return err
		}

		encryptedKey := make([]byte, keyLen)
		if _, err := io.ReadFull(in, encryptedKey); err != nil {
			return err
		}

		symKey, err := asym.DecryptKey(privBytes, encryptedKey)
		if err != nil {
			return err
		}

		if err := sym.DecryptStream(symKey, in, out); err != nil {
			return err
		}

		fmt.Println("Decrypted successfully")
		return nil
	},
}

func init() {
	rootCmd.AddCommand(decryptCmd)
}
