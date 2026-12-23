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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethanrange/tesserarius/internal/shell"
)

// loadConfig configures tesserarius with basic client auth, and files in a new directory.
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

func TestLoadConfigRejects(t *testing.T) {
	loadConfig(t, "https://auth.example.com/token")
	for k, v := range map[string]string{
		"TOKEN_URL": "http://auth.example.com/token", "CLIENT_SECRET_FILE": "", // basic needs a secret
		"CLIENT_AUTH": "none", "ACCESS_TOKEN_FILE": "",
	} {
		t.Run(k, func(t *testing.T) {
			t.Setenv("TESSERARIUS_"+k, v)
			if _, err := shell.LoadConfig(); err == nil {
				t.Errorf("TESSERARIUS_%s=%q was accepted", k, v)
			}
		})
	}
	for _, v := range []string{"", "0", "100", "-5", "80.5", "eighty", " 80", "1e2"} {
		t.Setenv("TESSERARIUS_REFRESH_PERCENT", v)
		if _, err := shell.LoadConfig(); err == nil {
			t.Errorf("TESSERARIUS_REFRESH_PERCENT=%q was accepted", v)
		}
	}
	for _, v := range []string{"1", "50", "80", "99"} {
		t.Setenv("TESSERARIUS_REFRESH_PERCENT", v)
		if _, err := shell.LoadConfig(); err != nil {
			t.Errorf("TESSERARIUS_REFRESH_PERCENT=%q: %v", v, err)
		}
	}
}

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

// Run against a TLS endpoint: it rotates rt1 to rt2, writes the files at 0600, then gets a
// redirect for rt2, which it doesn't follow. It stops promptly during the retry wait, and logs no
// tokens or secret.
func TestRun(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		id, secret, _ := r.BasicAuth()
		mu.Lock()
		seen = append(seen, r.URL.Path+" "+r.PostForm.Get("refresh_token")+" "+id+":"+secret+" "+r.PostForm.Get("client_secret"))
		mu.Unlock()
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

	var logs lockedBuffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { shell.Run(ctx, slog.New(slog.NewTextHandler(&logs, nil)), client, c); close(done) }()
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(logs.String(), "refresh failed"); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for the redirect")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run didn't stop during a wait")
	}

	mu.Lock()
	defer mu.Unlock()
	if want := []string{"/token rt1 client:s3cret ", "/token rt2 client:s3cret "}; !slices.Equal(seen, want) {
		t.Errorf("requests %q, want %q", seen, want)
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

// lockedBuffer is a log destination that can be read while Run writes to it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// sign-in writes what it reads at 0600, without one trailing newline, and refuses empty input or
// whitespace inside it, leaving the file alone and the token out of the error.
func TestSignIn(t *testing.T) {
	r := newRand(t)
	c, dir := loadConfig(t, "https://auth.example.com/token")
	path := filepath.Join(dir, "refresh_token")
	for range 50 {
		token := randomText(r, "rt-")
		if err := shell.SignIn(c, strings.NewReader(token+pick(r, "", "\n"))); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		info, _ := os.Stat(path)
		if err != nil || string(b) != token || info.Mode().Perm() != 0o600 {
			t.Fatalf("file holds %q (%v), mode %v; want %q at 0600", b, err, info.Mode().Perm(), token)
		}
		bad := pick(r, "", "\n", "\n\n", token+"\n\n", token+"\r\n", token+" ", " "+token,
			token[:6]+"\n"+token[6:], token[:6]+"\t"+token[6:])
		err = shell.SignIn(c, strings.NewReader(bad))
		if err == nil {
			t.Fatalf("%q was accepted", bad)
		}
		for _, part := range strings.Fields(bad) {
			if strings.Contains(err.Error(), part) {
				t.Fatalf("the error %q shows the input", err)
			}
		}
		if b, _ := os.ReadFile(path); string(b) != token {
			t.Fatalf("refused input changed the file to %q", b)
		}
	}
}
