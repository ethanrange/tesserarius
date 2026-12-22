//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeProvider is a token endpoint that records the requests it gets.
type fakeProvider struct {
	mu       sync.Mutex
	requests []*http.Request // with PostForm parsed
}

// startProvider starts a fakeProvider that answers each refresh token with answer. It returns a config
// that uses it, with "rt1" in the refresh token file, and a client that trusts it.
func startProvider(t *testing.T, answer func(refreshToken string) (status int, body string)) (*fakeProvider, config, *http.Client) {
	t.Helper()
	p := &fakeProvider{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		p.mu.Lock()
		p.requests = append(p.requests, r)
		p.mu.Unlock()
		status, body := answer(r.PostForm.Get("refresh_token"))
		if status == http.StatusTemporaryRedirect {
			w.Header().Set("Location", "/elsewhere")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	c := config{
		tokenURL:         srv.URL,
		clientID:         "client",
		refreshTokenFile: filepath.Join(dir, "refresh_token"),
		accessTokenFile:  filepath.Join(dir, "access_token"),
	}
	if err := os.WriteFile(c.refreshTokenFile, []byte("rt1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	client := newClient()
	client.Transport = srv.Client().Transport
	return p, c, client
}

// presented lists the refresh tokens the provider has been sent, in order.
func (p *fakeProvider) presented() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var tokens []string
	for _, r := range p.requests {
		tokens = append(tokens, r.PostForm.Get("refresh_token"))
	}
	return tokens
}

func (p *fakeProvider) last() *http.Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.requests[len(p.requests)-1]
}

// always answers every refresh token the same way.
func always(status int, body string) func(string) (int, string) {
	return func(string) (int, string) { return status, body }
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRotatedTokenIsSaved(t *testing.T) {
	p, c, client := startProvider(t, always(200, `{"access_token":"at1","refresh_token":"rt2","expires_in":600}`))
	tok, err := refresh(context.Background(), client, c, "rt1")
	if err != nil {
		t.Fatal(err)
	}
	if err := save(c, tok); err != nil {
		t.Fatal(err)
	}
	if got := read(t, c.refreshTokenFile); got != "rt2" {
		t.Errorf("refresh token file = %q, want rt2", got)
	}
	if got := read(t, c.accessTokenFile); got != "at1" {
		t.Errorf("access token file = %q, want at1", got)
	}
	for _, path := range []string{c.refreshTokenFile, c.accessTokenFile} {
		if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v, want 0600", path, info.Mode().Perm())
		}
	}
	if got := tok.lifetime(); got != 10*time.Minute {
		t.Errorf("lifetime = %v, want 10m", got)
	}
	want := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"rt1"}, "client_id": {"client"}}
	if got := p.last().PostForm; got.Encode() != want.Encode() {
		t.Errorf("form = %v, want %v", got, want)
	}
}

func TestLifetime(t *testing.T) {
	for body, want := range map[string]time.Duration{
		`{"access_token":"at1","expires_in":3600}`:   time.Hour,
		`{"access_token":"at1","expires_in":"3600"}`: time.Hour,
		`{"access_token":"at1"}`:                     defaultLifetime,
		`{"access_token":"at1","expires_in":0}`:      defaultLifetime,
	} {
		_, c, client := startProvider(t, always(200, body))
		tok, err := refresh(context.Background(), client, c, "rt1")
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		if got := tok.lifetime(); got != want {
			t.Errorf("%s: lifetime = %v, want %v", body, got, want)
		}
	}
}

func TestRejectionIsTerminal(t *testing.T) {
	for _, status := range []int{400, 401} {
		_, c, client := startProvider(t, always(status, `{"error":"invalid_grant","error_description":"used"}`))
		_, err := refresh(context.Background(), client, c, "rt1")
		var rej *rejectedError
		if !errors.As(err, &rej) || rej.code != "invalid_grant" {
			t.Errorf("HTTP %d: err = %v, want a rejection", status, err)
		}
	}
}

func TestOtherErrorsAreRetried(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
	}{
		{503, `{"error":"temporarily_unavailable"}`},
		{429, `{"error":"slow_down"}`},
		{403, `<html>blocked</html>`},
		{307, ``}, // a redirect, which must not be followed
		{200, `not json`},
		{200, `{"refresh_token":"rt2"}`},
	} {
		p, c, client := startProvider(t, always(tc.status, tc.body))
		_, err := refresh(context.Background(), client, c, "rt1")
		var rej *rejectedError
		if err == nil || errors.As(err, &rej) {
			t.Errorf("HTTP %d %s: err = %v, want a retryable error", tc.status, tc.body, err)
		}
		if n := len(p.presented()); n != 1 {
			t.Errorf("HTTP %d %s: provider got %d requests, want 1", tc.status, tc.body, n)
		}
	}
}

func TestBasicAuth(t *testing.T) {
	p, c, client := startProvider(t, always(200, `{"access_token":"at1"}`))
	c.clientSecret, c.basicAuth = "s3cret", true
	if _, err := refresh(context.Background(), client, c, "rt1"); err != nil {
		t.Fatal(err)
	}
	req := p.last()
	if id, secret, ok := req.BasicAuth(); !ok || id != "client" || secret != "s3cret" {
		t.Errorf("basic auth = %q %q %v", id, secret, ok)
	}
	if req.PostForm.Has("client_id") || req.PostForm.Has("client_secret") {
		t.Errorf("client credentials also sent in the form: %v", req.PostForm)
	}
}

func TestTokenURLMustBeHTTPS(t *testing.T) {
	t.Setenv("TESSERARIUS_CLIENT_ID", "client")
	t.Setenv("TESSERARIUS_REFRESH_TOKEN_FILE", "/r")
	t.Setenv("TESSERARIUS_ACCESS_TOKEN_FILE", "/a")
	t.Setenv("TESSERARIUS_TOKEN_URL", "http://example.com/token")
	if _, err := loadConfig(); err == nil {
		t.Error("an http TOKEN_URL was accepted")
	}
	t.Setenv("TESSERARIUS_TOKEN_URL", "https://example.com/token")
	if _, err := loadConfig(); err != nil {
		t.Error(err)
	}
}

func TestSecondInstanceIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "refresh_token")
	first, err := lock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if second, err := lock(path); err == nil {
		second.Close()
		t.Fatal("a second lock succeeded")
	}
}

// fastTimings shortens run's waits for the rest of the test.
func fastTimings(t *testing.T) {
	oldMin, oldMax, oldRecheck, oldLifetime := retryMin, retryMax, recheck, defaultLifetime
	retryMin, retryMax, recheck, defaultLifetime = 10*time.Millisecond, 50*time.Millisecond, 20*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { retryMin, retryMax, recheck, defaultLifetime = oldMin, oldMax, oldRecheck, oldLifetime })
}

// startRun runs run in the background until the test ends, logging to the returned buffer. Read the
// buffer only after calling the returned stop function.
func startRun(t *testing.T, client *http.Client, c config) (logs *bytes.Buffer, stop func()) {
	logs = &bytes.Buffer{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		run(ctx, slog.New(slog.NewTextHandler(logs, nil)), client, c)
		close(done)
	}()
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	return logs, stop
}

// waitFor fails the test if ok doesn't become true within a few seconds.
func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// fileIs reports whether path holds want.
func fileIs(path, want string) func() bool {
	return func() bool { b, _ := os.ReadFile(path); return string(b) == want }
}

func TestRunRotatesThenWaitsForANewSignIn(t *testing.T) {
	fastTimings(t)
	p, c, client := startProvider(t, func(refreshToken string) (int, string) {
		switch refreshToken {
		case "rt1": // expires quickly, so run refreshes again with rt2
			return 200, `{"access_token":"at1","refresh_token":"rt2"}`
		case "rt3":
			return 200, `{"access_token":"at3","refresh_token":"rt4","expires_in":3600}`
		}
		return 400, `{"error":"invalid_grant"}`
	})
	logs, stop := startRun(t, client, c)

	waitFor(t, "rt2 to be rejected", func() bool { return len(p.presented()) == 2 })
	time.Sleep(200 * time.Millisecond) // ten rechecks: rt2 must not be presented again
	if got := read(t, c.accessTokenFile); got != "at1" {
		t.Errorf("access token file = %q after the rejection, want at1 kept", got)
	}

	// A new sign-in.
	if err := os.WriteFile(c.refreshTokenFile, []byte("rt3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the new sign-in to be used", fileIs(c.accessTokenFile, "at3"))
	stop()

	if got, want := p.presented(), []string{"rt1", "rt2", "rt3"}; !slices.Equal(got, want) {
		t.Errorf("refresh tokens presented = %v, want %v", got, want)
	}
	if got := read(t, c.refreshTokenFile); got != "rt4" {
		t.Errorf("refresh token file = %q, want rt4", got)
	}
	if !strings.Contains(logs.String(), "sign in again") {
		t.Errorf("logs don't ask for a new sign-in:\n%s", logs)
	}
	for _, token := range []string{"rt1", "rt2", "rt3", "rt4", "at1", "at3"} {
		if strings.Contains(logs.String(), token) {
			t.Errorf("logs contain the token %s:\n%s", token, logs)
		}
	}
}

func TestRunKeepsTokensItCouldNotSave(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write to a read-only directory")
	}
	fastTimings(t)
	p, c, client := startProvider(t, func(refreshToken string) (int, string) {
		if refreshToken == "rt1" {
			return 200, `{"access_token":"at1","refresh_token":"rt2","expires_in":3600}`
		}
		return 400, `{"error":"invalid_grant"}`
	})
	dir := filepath.Dir(c.refreshTokenFile)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	startRun(t, client, c)

	waitFor(t, "the refresh", func() bool { return len(p.presented()) == 1 })
	time.Sleep(200 * time.Millisecond) // several failed saves
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the save", fileIs(c.accessTokenFile, "at1"))

	if got := read(t, c.refreshTokenFile); got != "rt2" {
		t.Errorf("refresh token file = %q, want rt2", got)
	}
	if got := p.presented(); !slices.Equal(got, []string{"rt1"}) {
		t.Errorf("refresh tokens presented = %v, want only rt1", got)
	}
}
