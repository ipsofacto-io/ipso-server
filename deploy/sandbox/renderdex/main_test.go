package main

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestRenderWritesAHashOfThePublishedPassword(t *testing.T) {
	t.Chdir("../../..")
	if err := run(); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile("deploy/sandbox/dex.runtime.yaml")
	if err != nil {
		t.Fatal(err)
	}
	rendered := string(body)
	if strings.Contains(rendered, "sandbox-password-hash") {
		t.Fatal("placeholder left in the rendered Dex config")
	}
	const marker = `hash: "`
	start := strings.Index(rendered, marker)
	if start < 0 {
		t.Fatal("rendered Dex config has no password hash")
	}
	rest := rendered[start+len(marker):]
	end := strings.Index(rest, `"`)
	if end < 0 {
		t.Fatal("rendered Dex config has no password hash")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(rest[:end]), []byte("sandbox-dev-only")); err != nil {
		t.Fatal(err)
	}
}
