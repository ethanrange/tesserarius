//go:build linux || darwin

package main

import (
	"bytes"
	"context"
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

// The shell is tested against real files and a real TLS endpoint. Its decisions are the core's,
// tested in core_test.go; these check that it carries out the commands faithfully.

func testConfig(t *testing.T, tokenURL string) config {
	t.Helper()
	u, err := parseHTTPSURL(tokenURL)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	return config{
		tokenURL:         u,
		auth:             publicClient{"client"},
		refreshTokenFile: filepath.Join(dir, "refresh_token"),
		accessTokenFile:  filepath.Join(dir, "access_token"),
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// What save writes, readRefreshTokenFile reads back, and both files are 0600.
func TestSaveThenReadRoundTrip(t *testing.T) {
	r := newRand(t)
	c := testConfig(t, "https://auth.example.com/token")
	for range 20 {
		refreshText, accessText := randomTokenText(r, "rt-"), randomTokenText(r, "at-")
		if e := save(c, saveTokens{refresh: some(newRefreshToken(refreshText)), access: newAccessToken(accessText)}); e != event(saved{}) {
			t.Fatalf("save: %s", describeEvent(e))
		}
		e, ok := readRefreshTokenFile(c.refreshTokenFile).(tokenRead)
		if !ok || e.token.reveal() != refreshText {
			t.Fatalf("read back %v, want %s", describeEvent(e), refreshText)
		}
		if got := readFile(t, c.accessTokenFile); got != accessText {
			t.Fatalf("access token file = %q, want %q", got, accessText)
		}
	}
	for _, path := range []string{c.refreshTokenFile, c.accessTokenFile} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, mode %v, want 0600", path, err, info.Mode().Perm())
		}
	}
	entries, _ := os.ReadDir(filepath.Dir(c.refreshTokenFile))
	if len(entries) != 2 {
		t.Errorf("temporary files left behind: %v", entries)
	}

	// Without a new refresh token, the old one stays.
	before := readFile(t, c.refreshTokenFile)
	save(c, saveTokens{refresh: none[refreshToken](), access: newAccessToken("at-only")})
	if got := readFile(t, c.refreshTokenFile); got != before {
		t.Errorf("refresh token file changed to %q", got)
	}

	// Whitespace around a token, as an editor leaves it, is dropped; an empty file is unreadable.
	os.WriteFile(c.refreshTokenFile, []byte("  rt-typed\n"), 0o600)
	if e, ok := readRefreshTokenFile(c.refreshTokenFile).(tokenRead); !ok || e.token.reveal() != "rt-typed" {
		t.Errorf("read %v", describeEvent(e))
	}
	os.WriteFile(c.refreshTokenFile, []byte("\n"), 0o600)
	if _, ok := readRefreshTokenFile(c.refreshTokenFile).(tokenUnreadable); !ok {
		t.Error("an empty refresh token file was read")
	}
}

// If the refresh token can't be written, the access token isn't either.
func TestSaveWritesTheRefreshTokenFirst(t *testing.T) {
	c := testConfig(t, "https://auth.example.com/token")
	c.refreshTokenFile = filepath.Join(t.TempDir(), "missing-dir", "refresh_token")
	e := save(c, saveTokens{refresh: some(newRefreshToken("rt-2")), access: newAccessToken("at-2")})
	if _, ok := e.(saveFailed); !ok {
		t.Fatalf("save: %s", describeEvent(e))
	}
	if _, err := os.Stat(c.accessTokenFile); !os.IsNotExist(err) {
		t.Errorf("the access token was written although the refresh token wasn't: %v", err)
	}
}

func TestSecondInstanceIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "refresh_token")
	first, err := lock(path)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := lock(path); err == nil {
		second.Close()
		t.Fatal("a second lock succeeded")
	}
	first.Close()
	again, err := lock(path)
	if err != nil {
		t.Fatalf("the lock wasn't released: %v", err)
	}
	again.Close()
}

// fakeProvider is a TLS token endpoint that answers each refresh token with answer, and records
// the requests it gets.
type fakeProvider struct {
	mu       sync.Mutex
	requests []*http.Request // with PostForm parsed
	client   *http.Client    // trusts the endpoint, and otherwise is newClient
	url      string
}

func startProvider(t *testing.T, answer func(refreshToken string) (status int, body string)) *fakeProvider {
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
	p.url = srv.URL + "/token"
	p.client = newClient()
	p.client.Transport = srv.Client().Transport
	return p
}

func always(status int, body string) func(string) (int, string) {
	return func(string) (int, string) { return status, body }
}

// requests lists the requests so far, as path and refresh token.
func (p *fakeProvider) presented() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var got []string
	for _, r := range p.requests {
		got = append(got, r.URL.Path+" "+r.PostForm.Get("refresh_token"))
	}
	return got
}

func (p *fakeProvider) last() *http.Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.requests[len(p.requests)-1]
}

// Each kind of client auth sends what it should, and only that.
func TestRefreshRequest(t *testing.T) {
	p := startProvider(t, always(200, `{"access_token":"at1","refresh_token":"rt2","expires_in":600}`))
	secret := clientSecret{newSecret("s3cret")}
	for _, tc := range []struct {
		auth      clientAuth
		wantForm  url.Values
		wantBasic bool
	}{
		{publicClient{"client"}, url.Values{"client_id": {"client"}}, false},
		{postSecret{"client", secret}, url.Values{"client_id": {"client"}, "client_secret": {"s3cret"}}, false},
		{basicSecret{"client", secret}, url.Values{}, true},
	} {
		c := testConfig(t, p.url)
		c.auth, c.scope, c.resource = tc.auth, "offline_access", "https://api.example.com"
		got := refresh(p.client, c, newRefreshToken("rt1"))
		if g, ok := got.(granted); !ok || g.access.reveal() != "at1" || g.lifetime != 10*time.Minute {
			t.Fatalf("%T: %s", tc.auth, describeEvent(got))
		}
		req := p.last()
		want := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"rt1"},
			"scope": {"offline_access"}, "resource": {"https://api.example.com"}}
		for k, v := range tc.wantForm {
			want[k] = v
		}
		if req.PostForm.Encode() != want.Encode() {
			t.Errorf("%T: form = %v, want %v", tc.auth, req.PostForm, want)
		}
		id, pw, ok := req.BasicAuth()
		if ok != tc.wantBasic || (ok && (id != "client" || pw != "s3cret")) {
			t.Errorf("%T: basic auth = %q %q %v", tc.auth, id, pw, ok)
		}
		if ua := req.Header.Get("User-Agent"); ua != "tesserarius/"+version {
			t.Errorf("User-Agent = %q", ua)
		}
	}
}

// A redirect isn't followed, so the refresh token goes only to TOKEN_URL, and it is retried later.
func TestRedirectIsNotFollowed(t *testing.T) {
	p := startProvider(t, always(http.StatusTemporaryRedirect, ``))
	got := refresh(p.client, testConfig(t, p.url), newRefreshToken("rt1"))
	if _, ok := got.(refreshFailed); !ok {
		t.Errorf("a redirect gave %s, want a retryable failure", describeEvent(got))
	}
	if got := p.presented(); !slices.Equal(got, []string{"/token rt1"}) {
		t.Errorf("requests = %v, want only the first", got)
	}
}

func TestNetworkErrorIsRetryable(t *testing.T) {
	c := testConfig(t, "https://127.0.0.1:1/token")
	if got := refresh(newClient(), c, newRefreshToken("rt1")); describeReply(got) != "refresh failed" {
		t.Errorf("got %s", describeEvent(got))
	}
}

// run, end to end: it rotates, stops presenting a rejected token, logs no tokens, and stops
// promptly on cancel while waiting.
func TestRunRotatesThenStops(t *testing.T) {
	p := startProvider(t, func(refreshToken string) (int, string) {
		if refreshToken == "rt1" { // expires at once, so run refreshes again with rt2
			return 200, `{"access_token":"at1","refresh_token":"rt2","expires_in":0.01}`
		}
		return 400, `{"error":"invalid_grant","error_description":"already used"}`
	})
	c := testConfig(t, p.url)
	os.WriteFile(c.refreshTokenFile, []byte("rt1\n"), 0o600)

	var logs bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		run(ctx, slog.New(slog.NewTextHandler(&logs, nil)), p.client, c)
		close(done)
	}()
	for deadline := time.Now().Add(5 * time.Second); len(p.presented()) < 2; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for the second refresh")
		}
	}
	time.Sleep(50 * time.Millisecond) // let run log the rejection and start its 10s wait
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("run didn't stop during a wait")
	}

	if got, want := p.presented(), []string{"/token rt1", "/token rt2"}; !slices.Equal(got, want) {
		t.Errorf("presented %v, want %v", got, want)
	}
	if readFile(t, c.refreshTokenFile) != "rt2" || readFile(t, c.accessTokenFile) != "at1" {
		t.Errorf("files hold %q and %q", readFile(t, c.refreshTokenFile), readFile(t, c.accessTokenFile))
	}
	out := logs.String()
	if !strings.Contains(out, "msg=refreshed") || !strings.Contains(out, "sign in again") {
		t.Errorf("logs miss the refresh or the rejection:\n%s", out)
	}
	for _, tok := range []string{"rt1", "rt2", "at1"} {
		if strings.Contains(out, tok) {
			t.Errorf("logs contain %s:\n%s", tok, out)
		}
	}
}
