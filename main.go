//go:build linux || darwin

// Command tesserarius keeps one OAuth sign-in alive when the provider rotates refresh tokens: each
// refresh returns a new refresh token, and the old one stops working. It is the token's only holder.
// Before the access token expires it refreshes, saves the new refresh token, and only then writes the
// new access token to a file for another program (such as a proxy) to read.
//
// It builds only for Linux and macOS, because it uses flock(2).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const version = "0.1.0-dev"

// These are variables, not constants, only so that tests can shorten them.
var (
	retryMin        = 5 * time.Second
	retryMax        = 5 * time.Minute
	recheck         = 10 * time.Second // how often to look for a new sign-in after a rejection
	defaultLifetime = 5 * time.Minute  // when the provider doesn't say how long access tokens last
)

const requestTimeout = 8 * time.Second // under Docker's 10s stop grace, so a refresh in flight can be saved

// config comes from environment variables; see README.md.
type config struct {
	tokenURL         string
	clientID         string
	clientSecret     string // empty for public clients
	basicAuth        bool   // send the client credentials as HTTP Basic rather than in the form
	scope            string
	resource         string
	refreshTokenFile string
	accessTokenFile  string
}

// tokenResponse is the part of an RFC 6749 token response that tesserarius uses.
type tokenResponse struct {
	AccessToken      string      `json:"access_token"`
	RefreshToken     string      `json:"refresh_token"`
	ExpiresIn        json.Number `json:"expires_in"` // some providers send a string, such as "3600"
	Error            string      `json:"error"`
	ErrorDescription string      `json:"error_description"`
}

// lifetime is how long the access token lasts.
func (t tokenResponse) lifetime() time.Duration {
	seconds, err := t.ExpiresIn.Float64()
	if err != nil || seconds <= 0 {
		return defaultLifetime
	}
	return time.Duration(seconds * float64(time.Second))
}

// rejectedError is the provider refusing the refresh token (e.g. invalid_grant). Retrying won't help,
// and against providers that detect reuse it could revoke the whole sign-in, so nobody retries it.
type rejectedError struct{ code, description string }

func (e *rejectedError) Error() string {
	return fmt.Sprintf("the provider rejected the refresh token: %s %s", e.code, e.description)
}

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	c, err := loadConfig()
	if err != nil {
		log.Error("bad configuration", "err", err)
		os.Exit(2)
	}
	lockFile, err := lock(c.refreshTokenFile)
	if err != nil {
		log.Error("can't start", "err", err)
		os.Exit(1)
	}
	defer lockFile.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Info("starting", "version", version, "token_url", c.tokenURL)
	run(ctx, log, newClient(), c)
	log.Info("stopped")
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

func loadConfig() (config, error) {
	c := config{
		tokenURL:         os.Getenv("TESSERARIUS_TOKEN_URL"),
		clientID:         os.Getenv("TESSERARIUS_CLIENT_ID"),
		scope:            os.Getenv("TESSERARIUS_SCOPE"),
		resource:         os.Getenv("TESSERARIUS_RESOURCE"),
		refreshTokenFile: os.Getenv("TESSERARIUS_REFRESH_TOKEN_FILE"),
		accessTokenFile:  os.Getenv("TESSERARIUS_ACCESS_TOKEN_FILE"),
	}
	if u, err := url.Parse(c.tokenURL); err != nil || u.Scheme != "https" || u.Host == "" {
		return c, errors.New("TESSERARIUS_TOKEN_URL must be an https URL")
	}
	if c.clientID == "" || c.refreshTokenFile == "" || c.accessTokenFile == "" {
		return c, errors.New("TESSERARIUS_CLIENT_ID, TESSERARIUS_REFRESH_TOKEN_FILE and TESSERARIUS_ACCESS_TOKEN_FILE are required")
	}
	if path := os.Getenv("TESSERARIUS_CLIENT_SECRET_FILE"); path != "" {
		secret, err := readToken(path)
		if err != nil {
			return c, err
		}
		c.clientSecret = secret
	}
	switch auth := os.Getenv("TESSERARIUS_CLIENT_AUTH"); auth {
	case "", "post":
	case "basic":
		c.basicAuth = true
	default:
		return c, fmt.Errorf("TESSERARIUS_CLIENT_AUTH must be post or basic, not %q", auth)
	}
	return c, nil
}

// lock stops a second tesserarius from using the same refresh token: whichever refreshed second
// would present a used token, and the sign-in would die.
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

// run refreshes until ctx is cancelled. Only the waits are interrupted: a refresh, and saving what it
// returned, always run to the end.
func run(ctx context.Context, log *slog.Logger, client *http.Client, c config) {
	retry := retryMin
	rejected := ""             // the refresh token the provider last rejected, until a new sign-in replaces it
	var unsaved *tokenResponse // a refresh's tokens until they are saved; the only copy of the new refresh token
	var refreshedAt time.Time
	for {
		wait := recheck
		if unsaved == nil {
			refreshToken, err := readToken(c.refreshTokenFile)
			switch {
			case err != nil:
				log.Error("can't read the refresh token", "err", err)
			case refreshToken == rejected:
				// Waiting for a new sign-in to replace it.
			default:
				tok, err := refresh(context.Background(), client, c, refreshToken)
				var rej *rejectedError
				switch {
				case errors.As(err, &rej):
					rejected = refreshToken
					log.Error("sign in again: the provider rejected the refresh token", "error", rej.code, "description", rej.description)
				case err != nil:
					wait, retry = retry, min(retry*2, retryMax)
					log.Warn("refresh failed; retrying", "err", err, "in", wait)
				default:
					unsaved, refreshedAt = &tok, time.Now()
				}
			}
		}
		if unsaved != nil {
			if err := save(c, *unsaved); err != nil {
				// Keep the tokens and retry the save. Refreshing instead would lose the new refresh token.
				wait, retry = retry, min(retry*2, retryMax)
				log.Error("can't save the new tokens; retrying", "err", err, "in", wait)
			} else {
				lifetime := unsaved.lifetime()
				wait = time.Until(refreshedAt.Add(lifetime * 4 / 5)) // negative if saving took that long: refresh now
				unsaved, rejected, retry = nil, "", retryMin
				log.Info("refreshed", "access_token_lifetime", lifetime, "next_refresh_in", wait.Round(time.Second))
			}
		}
		select {
		case <-ctx.Done():
			if unsaved != nil {
				log.Error("stopping with a new refresh token that couldn't be saved; sign in again")
			}
			return
		case <-time.After(wait):
		}
	}
}

// save writes the new refresh token, if the provider sent one, and only then the access token.
func save(c config, tok tokenResponse) error {
	if tok.RefreshToken != "" {
		if err := writeFileAtomic(c.refreshTokenFile, tok.RefreshToken); err != nil {
			return err
		}
	}
	return writeFileAtomic(c.accessTokenFile, tok.AccessToken)
}

// refresh makes an RFC 6749 refresh_token grant request.
func refresh(ctx context.Context, client *http.Client, c config, refreshToken string) (tokenResponse, error) {
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
	if c.scope != "" {
		form.Set("scope", c.scope)
	}
	if c.resource != "" {
		form.Set("resource", c.resource) // RFC 8707
	}
	if !c.basicAuth {
		form.Set("client_id", c.clientID)
		if c.clientSecret != "" {
			form.Set("client_secret", c.clientSecret)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return tokenResponse{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "tesserarius/"+version)
	if c.basicAuth {
		req.SetBasicAuth(url.QueryEscape(c.clientID), url.QueryEscape(c.clientSecret)) // RFC 6749 2.3.1
	}

	resp, err := client.Do(req)
	if err != nil {
		return tokenResponse{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return tokenResponse{}, err
	}
	var tok tokenResponse
	jsonErr := json.Unmarshal(body, &tok)
	is4xx := resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests
	switch {
	case is4xx && tok.Error != "":
		return tokenResponse{}, &rejectedError{tok.Error, tok.ErrorDescription}
	case resp.StatusCode != http.StatusOK:
		return tokenResponse{}, fmt.Errorf("token endpoint returned HTTP %d", resp.StatusCode)
	case jsonErr != nil:
		return tokenResponse{}, fmt.Errorf("token endpoint returned unreadable JSON: %w", jsonErr)
	case tok.AccessToken == "":
		return tokenResponse{}, errors.New("token endpoint returned no access_token")
	}
	return tok, nil
}

// readToken reads a token file, without surrounding whitespace.
func readToken(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return token, nil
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
