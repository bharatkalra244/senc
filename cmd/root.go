package cmd

import (
	"os"

	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "senc",
	Short: "senc - secure hybrid encryption CLI",
	Long:  "senc is a hybrid encryption tool using symmetric + asymmetric encryption.",
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}
