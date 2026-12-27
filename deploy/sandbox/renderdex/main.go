// Command renderdex writes the Dex config the sandbox stack mounts.
// The password hash is created here so the repository never stores it.
package main

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "renderdex: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	template, err := os.ReadFile("deploy/sandbox/dex.yaml")
	if err != nil {
		return err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("sandbox-dev-only"), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	rendered := strings.ReplaceAll(string(template), "sandbox-password-hash", string(hash))
	if strings.Contains(rendered, "sandbox-password-hash") || !strings.Contains(rendered, string(hash)) {
		return fmt.Errorf("the Dex template has no password placeholder")
	}
	return os.WriteFile("deploy/sandbox/dex.runtime.yaml", []byte(rendered), 0o644)
}
