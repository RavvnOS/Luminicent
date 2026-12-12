package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Show Luminicent version",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println("Luminicent v0.1.0")
	},
}

func init() {
	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(NewTestCmd())
	rootCmd.AddCommand(NewScanCmd())
}
