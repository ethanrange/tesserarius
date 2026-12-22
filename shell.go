//go:build linux || darwin

package main

// The imperative shell: the only code with effects. It runs each command the core returns and
// turns the result into an event. The decisions are all in core.go.

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const requestTimeout = 8 * time.Second // under Docker's 10s stop grace, so a refresh in flight can be saved

// run carries out the core's commands until it says to stop. ctx cancels only the waits: a
// refresh, and saving what it returned, always run to the end.
func run(ctx context.Context, log *slog.Logger, client *http.Client, c config) {
	s, cmd := start()
	for {
		var e event
		switch cmd := cmd.(type) {
		case readRefreshToken:
			e = readRefreshTokenFile(c.refreshTokenFile)
		case postRefresh:
			e = refresh(client, c, cmd.token)
		case saveTokens:
			e = save(c, cmd)
		case wait:
			e = sleep(ctx, cmd.duration)
		case stop:
			return
		default:
			panic(fmt.Sprintf("run: unknown command %T", cmd))
		}
		t := step(s, e, time.Now())
		for _, line := range t.log {
			log.LogAttrs(context.Background(), line.level, line.msg, line.attrs...)
		}
		s, cmd = t.next, t.do
	}
}

// newClient makes the HTTP client for the token endpoint. It doesn't follow redirects, so the
// refresh token and client secret are only ever sent to TOKEN_URL.
func newClient() *http.Client {
	return &http.Client{
		Timeout: requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// refresh makes an RFC 6749 refresh_token grant request and parses the reply.
func refresh(client *http.Client, c config, token refreshToken) reply {
	req, err := refreshRequest(c, token)
	if err != nil {
		return refreshFailed{err.Error()}
	}
	resp, err := client.Do(req)
	if err != nil {
		return refreshFailed{err.Error()}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return refreshFailed{err.Error()}
	}
	return parseReply(resp.StatusCode, body)
}

// refreshRequest builds the request that presents token. It has no context: a stop signal doesn't
// cancel a refresh, which instead has the client's timeout.
func refreshRequest(c config, token refreshToken) (*http.Request, error) {
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token.reveal()}}
	if c.scope != "" {
		form.Set("scope", c.scope)
	}
	if c.resource != "" {
		form.Set("resource", c.resource)
	}
	switch a := c.auth.(type) {
	case publicClient:
		form.Set("client_id", string(a.id))
	case postSecret:
		form.Set("client_id", string(a.id))
		form.Set("client_secret", a.secret.reveal())
	case basicSecret:
		// Sent as a header, below.
	default:
		panic(fmt.Sprintf("refreshRequest: unknown client auth %T", c.auth))
	}
	req, err := http.NewRequest(http.MethodPost, c.tokenURL.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "tesserarius/"+version)
	if a, ok := c.auth.(basicSecret); ok {
		req.SetBasicAuth(url.QueryEscape(string(a.id)), url.QueryEscape(a.secret.reveal())) // RFC 6749 2.3.1
	}
	return req, nil
}

// readRefreshTokenFile reads the refresh token file.
func readRefreshTokenFile(path string) event {
	s, err := readSecretFile(path)
	if err != nil {
		return tokenUnreadable{err.Error()}
	}
	return tokenRead{refreshToken{s}}
}

// readSecretFile reads a file holding a token or secret, without surrounding whitespace.
func readSecretFile(path string) (secret, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return secret{}, err
	}
	text := strings.TrimSpace(string(b))
	if text == "" {
		return secret{}, fmt.Errorf("%s is empty", path)
	}
	return newSecret(text), nil
}

// save writes the new refresh token, if there is one, and only then the access token.
func save(c config, cmd saveTokens) event {
	if refresh, ok := cmd.refresh.get(); ok {
		if err := writeFileAtomic(c.refreshTokenFile, refresh.reveal()); err != nil {
			return saveFailed{err.Error()}
		}
	}
	if err := writeFileAtomic(c.accessTokenFile, cmd.access.reveal()); err != nil {
		return saveFailed{err.Error()}
	}
	return saved{}
}

// writeFileAtomic replaces path with data, readable only by its owner. Readers see the old contents
// or the new, never part, and the new contents survive a crash once it returns.
func writeFileAtomic(path, data string) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*") // created with mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // does nothing once renamed
	if _, err := f.WriteString(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync() // makes the rename itself durable
}

// sleep waits for d, or until ctx is cancelled.
func sleep(ctx context.Context, d time.Duration) event {
	if ctx.Err() != nil {
		return stopRequested{}
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return stopRequested{}
	case <-timer.C:
		return waitEnded{}
	}
}

// lock stops a second tesserarius from using the same refresh token: whichever refreshed second
// would present a used token, and the sign-in would die. The lock lasts until the file is closed.
func lock(refreshTokenFile string) (*os.File, error) {
	f, err := os.OpenFile(refreshTokenFile+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another tesserarius is using %s: %w", refreshTokenFile, err)
	}
	return f, nil
}
