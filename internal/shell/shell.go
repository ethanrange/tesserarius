//go:build linux || darwin

package shell

import (
	"context"
	"errors"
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
	"unicode"

	"github.com/ethanrange/tesserarius/internal/core"
)

const Version = "0.1.0-dev"

// ctx cancels only waits, never a refresh or a save.
func Run(ctx context.Context, log *slog.Logger, client *http.Client, c Config) {
	log.Info("starting", "version", Version, "token_url", c.tokenURL)
	s, cmd := core.Start(c.refreshAt, c.lifetime)
	for {
		var e core.Event
		switch cmd := cmd.(type) {
		case core.ReadRefreshToken:
			e = readRefreshToken(c.refreshTokenFile)
		case core.PostRefresh:
			e = refresh(client, c, cmd.Token)
		case core.SaveTokens:
			e = save(c, cmd)
		case core.Wait:
			e = sleep(ctx, cmd.Duration)
		case core.Stop:
			return
		default:
			panic(fmt.Sprintf("Run: unknown command %T", cmd))
		}
		t := core.Step(s, e, time.Now())
		for _, l := range t.Log {
			log.LogAttrs(context.Background(), l.Level, l.Msg, l.Attrs...)
		}
		s, cmd = t.Next, t.Do
	}
}

// No redirects, so secrets only go to the token URL.
func NewClient() *http.Client {
	return &http.Client{
		Timeout:       8 * time.Second, // under Docker's 10s stop grace
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func refresh(client *http.Client, c Config, token core.RefreshToken) core.RefreshOutcome {
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token.Reveal()}}
	if c.scope != "" {
		form.Set("scope", c.scope)
	}
	if c.resource != "" {
		form.Set("resource", c.resource)
	}
	switch a := c.auth.(type) {
	case publicClient:
		form.Set("client_id", a.id)
	case postSecret:
		form.Set("client_id", a.id)
		form.Set("client_secret", a.secret.Reveal())
	case basicSecret:
	default:
		panic(fmt.Sprintf("refresh: unknown client auth %T", c.auth))
	}
	req, err := http.NewRequest(http.MethodPost, c.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return core.RefreshFailed{Reason: err.Error()}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "tesserarius/"+Version)
	if a, ok := c.auth.(basicSecret); ok {
		req.SetBasicAuth(url.QueryEscape(a.id), url.QueryEscape(a.secret.Reveal()))
	}
	resp, err := client.Do(req)
	if err != nil {
		return core.RefreshFailed{Reason: err.Error()}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return core.RefreshFailed{Reason: err.Error()}
	}
	return core.ParseReply(resp.StatusCode, body)
}

func readRefreshToken(path string) core.ReadOutcome {
	text, err := readSecretFile(path)
	if err != nil {
		return core.TokenUnreadable{Reason: err.Error()}
	}
	return core.TokenRead{Token: core.NewRefreshToken(text)}
}

func readSecretFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	text := strings.TrimSpace(string(b))
	if text == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return text, nil
}

// The refresh token goes first: it may be the only copy.
func save(c Config, cmd core.SaveTokens) core.SaveOutcome {
	if cmd.Refresh != nil {
		if err := writeFileAtomic(c.refreshTokenFile, cmd.Refresh.Reveal()); err != nil {
			return core.SaveFailed{Reason: err.Error()}
		}
	}
	if err := writeFileAtomic(c.accessTokenFile, cmd.Access.Reveal()); err != nil {
		return core.SaveFailed{Reason: err.Error()}
	}
	return core.Saved{}
}

func writeFileAtomic(path, data string) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*") // creates it at 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // a no-op once renamed
	_, err = f.WriteString(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync() // makes the rename durable
}

func sleep(ctx context.Context, d time.Duration) core.WaitOutcome {
	if ctx.Err() != nil {
		return core.StopRequested{}
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return core.StopRequested{}
	case <-timer.C:
		return core.WaitEnded{}
	}
}

// The lock holds until the returned file is closed.
func Lock(c Config) (*os.File, error) {
	f, err := os.OpenFile(c.refreshTokenFile+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another tesserarius is using %s: %w", c.refreshTokenFile, err)
	}
	return f, nil
}

// No lock: a running tesserarius holds it, and picks up the new token itself.
func SignIn(c Config, stdin io.Reader) error {
	b, err := io.ReadAll(io.LimitReader(stdin, 1<<16))
	if err != nil {
		return err
	}
	token := strings.TrimSuffix(string(b), "\n")
	if token == "" || strings.IndexFunc(token, unicode.IsSpace) >= 0 {
		return errors.New("stdin must hold one refresh token, on one line")
	}
	return writeFileAtomic(c.refreshTokenFile, token)
}
