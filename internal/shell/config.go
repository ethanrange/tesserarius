//go:build linux || darwin

package shell

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"

	"github.com/ethanrange/tesserarius/internal/core"
)

// Config is parsed once from the environment (see README.md), and is valid by construction.
type Config struct {
	tokenURL         string // an absolute https URL
	auth             clientAuth
	scope, resource  string // sent with each refresh, unless empty
	refreshAt        core.RefreshPercent
	refreshTokenFile string
	accessTokenFile  string
}

// clientAuth is how tesserarius identifies itself. Basic without a secret can't be represented.
type clientAuth interface{ isClientAuth() }

type (
	publicClient struct{ id string } // client_id in the form
	postSecret   struct {            // client_id and client_secret in the form
		id     string
		secret core.ClientSecret
	}
	basicSecret struct { // HTTP Basic (RFC 6749 2.3.1)
		id     string
		secret core.ClientSecret
	}
)

func (publicClient) isClientAuth() {}
func (postSecret) isClientAuth()   {}
func (basicSecret) isClientAuth()  {}

func LoadConfig() (Config, error) {
	c := Config{
		tokenURL:         os.Getenv("TESSERARIUS_TOKEN_URL"),
		scope:            os.Getenv("TESSERARIUS_SCOPE"),
		resource:         os.Getenv("TESSERARIUS_RESOURCE"),
		refreshTokenFile: os.Getenv("TESSERARIUS_REFRESH_TOKEN_FILE"),
		accessTokenFile:  os.Getenv("TESSERARIUS_ACCESS_TOKEN_FILE"),
	}
	if u, err := url.Parse(c.tokenURL); err != nil || u.Scheme != "https" || u.Host == "" {
		return Config{}, errors.New("TESSERARIUS_TOKEN_URL must be an https URL")
	}
	id := os.Getenv("TESSERARIUS_CLIENT_ID")
	if id == "" || c.refreshTokenFile == "" || c.accessTokenFile == "" {
		return Config{}, errors.New("TESSERARIUS_CLIENT_ID, TESSERARIUS_REFRESH_TOKEN_FILE and TESSERARIUS_ACCESS_TOKEN_FILE are required")
	}
	var secret *core.ClientSecret // nil for a public client
	if path := os.Getenv("TESSERARIUS_CLIENT_SECRET_FILE"); path != "" {
		text, err := readSecretFile(path)
		if err != nil {
			return Config{}, err
		}
		s := core.NewClientSecret(text)
		secret = &s
	}
	percent := "80"
	if v, ok := os.LookupEnv("TESSERARIUS_REFRESH_PERCENT"); ok {
		percent = v
	}
	n, err := strconv.Atoi(percent)
	if err == nil {
		c.refreshAt, err = core.NewRefreshPercent(n)
	}
	if err != nil {
		return Config{}, errors.New("TESSERARIUS_REFRESH_PERCENT must be a whole number from 1 to 99")
	}
	switch method := os.Getenv("TESSERARIUS_CLIENT_AUTH"); {
	case (method == "" || method == "post") && secret == nil:
		c.auth = publicClient{id}
	case method == "" || method == "post":
		c.auth = postSecret{id, *secret}
	case method == "basic" && secret != nil:
		c.auth = basicSecret{id, *secret}
	case method == "basic":
		return Config{}, errors.New("TESSERARIUS_CLIENT_AUTH=basic needs TESSERARIUS_CLIENT_SECRET_FILE")
	default:
		return Config{}, fmt.Errorf("TESSERARIUS_CLIENT_AUTH must be post or basic, not %q", method)
	}
	return c, nil
}
