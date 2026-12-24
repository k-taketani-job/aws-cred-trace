package main

import (
	"fmt"
	"os"

	"github.com/k-taketani-job/cred-origin/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
