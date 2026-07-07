package main

import (
	"context"
	"fmt"
	"os"

	"keypass/internal/tui"
)

func main() {
	if err := tui.Run(context.Background(), tui.Config{}); err != nil {
		fmt.Fprintf(os.Stderr, "keypass: %v\n", err)
		os.Exit(1)
	}
}
