//go:build linux || darwin

package test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ethanrange/tesserarius/internal/shell"
)

func loadConfig(t *testing.T, tokenURL string) (shell.Config, string) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "client_secret"), []byte("s3cret\n"), 0o600)
	for k, v := range map[string]string{
		"TOKEN_URL": tokenURL, "CLIENT_ID": "client", "CLIENT_AUTH": "basic",
		"CLIENT_SECRET_FILE": filepath.Join(dir, "client_secret"),
		"REFRESH_TOKEN_FILE": filepath.Join(dir, "refresh_token"),
		"ACCESS_TOKEN_FILE":  filepath.Join(dir, "access_token"),
		"SCOPE":              "", "RESOURCE": "",
	} {
		t.Setenv("TESSERARIUS_"+k, v)
	}
	c, err := shell.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	return c, dir
}

// Tests that bad settings are refused at start-up.
func TestLoadConfigRejects(t *testing.T) {
	t.Setenv("TESSERARIUS_REFRESH_FRACTION", "1") // the largest allowed
	t.Setenv("TESSERARIUS_ACCESS_TOKEN_LIFETIME", "90s")
	loadConfig(t, "https://auth.example.com/token")
	for k, vs := range map[string][]string{
		"TOKEN_URL": {"http://auth.example.com/token"}, "CLIENT_SECRET_FILE": {""}, // basic needs a secret
		"CLIENT_AUTH": {"none"}, "ACCESS_TOKEN_FILE": {""},
		"REFRESH_FRACTION":      {"", "0", "-0.5", "1.0001", "80", "NaN", "Inf", "80%", " 0.8"},
		"ACCESS_TOKEN_LIFETIME": {"", "0", "-1m", "600", " 10m"},
	} {
		for _, v := range vs {
			t.Run(k, func(t *testing.T) {
				t.Setenv("TESSERARIUS_"+k, v)
				if _, err := shell.LoadConfig(); err == nil {
					t.Errorf("TESSERARIUS_%s=%q was accepted", k, v)
				}
			})
		}
	}
}

// Tests that a second copy can't take the lock on the same refresh token.
func TestSecondInstanceIsRefused(t *testing.T) {
	c, _ := loadConfig(t, "https://auth.example.com/token")
	first, err := shell.Lock(c)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if second, err := shell.Lock(c); err == nil {
		second.Close()
		t.Fatal("a second lock succeeded")
	}
}

// Tests a full run: rotating the token, writing both files at 0600, ignoring a redirect, stopping promptly and logging no secrets.
func TestRun(t *testing.T) {
	seen := make(chan string, 10)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		id, secret, _ := r.BasicAuth()
		seen <- r.URL.Path + " " + r.PostForm.Get("refresh_token") + " " + id + ":" + secret + " " + r.PostForm.Get("client_secret")
		if r.PostForm.Get("refresh_token") == "rt1" {
			io.WriteString(w, `{"access_token":"at1","refresh_token":"rt2","expires_in":0.01}`)
			return
		}
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c, dir := loadConfig(t, srv.URL+"/token")
	os.WriteFile(filepath.Join(dir, "refresh_token"), []byte("rt1\n"), 0o600)
	client := shell.NewClient()
	client.Transport = srv.Client().Transport

	var logs bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { shell.Run(ctx, slog.New(slog.NewTextHandler(&logs, nil)), client, c); close(done) }()
	for _, want := range []string{"/token rt1 client:s3cret ", "/token rt2 client:s3cret "} {
		select {
		case got := <-seen:
			if got != want {
				t.Fatalf("request %q, want %q", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %q", want)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run didn't stop")
	}

	if len(seen) > 0 {
		t.Errorf("followed the redirect to %q", <-seen)
	}
	for name, want := range map[string]string{"refresh_token": "rt2", "access_token": "at1"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		info, _ := os.Stat(filepath.Join(dir, name))
		if err != nil || string(b) != want || info.Mode().Perm() != 0o600 {
			t.Errorf("%s holds %q (%v), mode %v; want %q at 0600", name, b, err, info.Mode().Perm(), want)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 3 { // the secret and the two tokens
		t.Errorf("leftover files: %v", entries)
	}
	for _, s := range []string{"rt1", "rt2", "at1", "s3cret"} {
		if strings.Contains(logs.String(), s) {
			t.Errorf("logs contain %s:\n%s", s, logs.String())
		}
	}
}

// Tests that sign-in writes one token at 0600, and refuses anything else without changing the file or echoing it.
func TestSignIn(t *testing.T) {
	c, dir := loadConfig(t, "https://auth.example.com/token")
	path := filepath.Join(dir, "refresh_token")
	for _, in := range []string{"zq-1", "zq-2\n"} {
		if err := shell.SignIn(c, strings.NewReader(in)); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		info, _ := os.Stat(path)
		if err != nil || string(b) != strings.TrimSuffix(in, "\n") || info.Mode().Perm() != 0o600 {
			t.Fatalf("file holds %q (%v), mode %v after %q", b, err, info.Mode().Perm(), in)
		}
	}
	for _, bad := range []string{"", "\n", "zq-3\n\n", "zq-3\r\n", "zq-3 ", "zq\n-3", "zq\t-3"} {
		err := shell.SignIn(c, strings.NewReader(bad))
		if err == nil || strings.Contains(err.Error(), "zq") {
			t.Fatalf("%q gave %v", bad, err)
		}
		if b, _ := os.ReadFile(path); string(b) != "zq-2" {
			t.Fatalf("refused input changed the file to %q", b)
		}
	}
}
