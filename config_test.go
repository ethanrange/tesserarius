//go:build linux || darwin

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Every combination of TESSERARIUS_CLIENT_AUTH and a client secret, present or not.
func TestParseClientAuth(t *testing.T) {
	secret := clientSecret{newSecret("s3cret")}
	for _, tc := range []struct {
		method    string
		hasSecret bool
		want      string // the variant's type, or "error"
	}{
		{"", false, "main.publicClient"},
		{"", true, "main.postSecret"},
		{"post", false, "main.publicClient"},
		{"post", true, "main.postSecret"},
		{"basic", false, "error"}, // basic without a secret can't be represented
		{"basic", true, "main.basicSecret"},
		{"Basic", true, "error"},
		{"none", false, "error"},
	} {
		s := none[clientSecret]()
		if tc.hasSecret {
			s = some(secret)
		}
		auth, err := parseClientAuth("client", tc.method, s)
		got := fmt.Sprintf("%T", auth)
		if err != nil {
			got = "error"
		}
		if got != tc.want {
			t.Errorf("method %q, secret %v: got %s (%v), want %s", tc.method, tc.hasSecret, got, err, tc.want)
		}
	}
}

func TestParseHTTPSURL(t *testing.T) {
	for text, ok := range map[string]bool{
		"https://auth.example.com/oauth/token": true,
		"HTTPS://auth.example.com/token":       true,
		"https://127.0.0.1:8443/token":         true,
		"http://auth.example.com/token":        false,
		"https:///token":                       false,
		"auth.example.com/token":               false,
		"ftp://auth.example.com":               false,
		"":                                     false,
		"https://exa mple.com":                 false,
	} {
		if _, err := parseHTTPSURL(text); (err == nil) != ok {
			t.Errorf("%q: err = %v, want ok %v", text, err, ok)
		}
	}
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "client_secret")
	if err := os.WriteFile(secretFile, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TESSERARIUS_TOKEN_URL", "https://auth.example.com/token")
	t.Setenv("TESSERARIUS_CLIENT_ID", "client")
	t.Setenv("TESSERARIUS_REFRESH_TOKEN_FILE", "/state/refresh_token")
	t.Setenv("TESSERARIUS_ACCESS_TOKEN_FILE", "/out/access_token")
	t.Setenv("TESSERARIUS_CLIENT_SECRET_FILE", secretFile)
	t.Setenv("TESSERARIUS_CLIENT_AUTH", "basic")
	t.Setenv("TESSERARIUS_SCOPE", "offline_access")
	c, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if a, ok := c.auth.(basicSecret); !ok || a.id != "client" || a.secret.reveal() != "s3cret" {
		t.Errorf("auth = %T, want basic with the secret from the file", c.auth)
	}
	if c.scope != "offline_access" || c.resource != "" || c.refreshTokenFile != "/state/refresh_token" {
		t.Errorf("config = %+v", c)
	}

	t.Setenv("TESSERARIUS_CLIENT_SECRET_FILE", filepath.Join(dir, "missing"))
	if _, err := loadConfig(); err == nil {
		t.Error("a missing client secret file was accepted")
	}
	t.Setenv("TESSERARIUS_CLIENT_SECRET_FILE", "")
	if _, err := loadConfig(); err == nil {
		t.Error("basic auth without a secret was accepted")
	}
	t.Setenv("TESSERARIUS_CLIENT_AUTH", "")
	t.Setenv("TESSERARIUS_ACCESS_TOKEN_FILE", "")
	if _, err := loadConfig(); err == nil {
		t.Error("a missing TESSERARIUS_ACCESS_TOKEN_FILE was accepted")
	}
}
