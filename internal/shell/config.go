//go:build linux || darwin

package shell

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/ethanrange/tesserarius/internal/core"
)

type Config struct {
	tokenURL         string
	auth             clientAuth
	scope, resource  string
	refreshAt        core.RefreshFraction
	lifetime         time.Duration
	refreshTokenFile string
	accessTokenFile  string
}

type clientAuth interface{ isClientAuth() }

type (
	publicClient struct{ id string }
	postSecret   struct {
		id     string
		secret core.ClientSecret
	}
	basicSecret struct {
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
	var secret *core.ClientSecret
	if path := os.Getenv("TESSERARIUS_CLIENT_SECRET_FILE"); path != "" {
		text, err := readSecretFile(path)
		if err != nil {
			return Config{}, err
		}
		s := core.NewClientSecret(text)
		secret = &s
	}
	fraction := "0.8"
	if v, ok := os.LookupEnv("TESSERARIUS_REFRESH_FRACTION"); ok {
		fraction = v
	}
	f, err := strconv.ParseFloat(fraction, 64)
	if err == nil {
		c.refreshAt, err = core.NewRefreshFraction(f)
	}
	if err != nil {
		return Config{}, errors.New("TESSERARIUS_REFRESH_FRACTION must be a number above 0 and at most 1 (default: 0.8)")
	}
	if v, ok := os.LookupEnv("TESSERARIUS_ACCESS_TOKEN_LIFETIME"); ok {
		if c.lifetime, err = time.ParseDuration(v); err != nil || c.lifetime <= 0 {
			return Config{}, errors.New("TESSERARIUS_ACCESS_TOKEN_LIFETIME must be a positive duration, such as 10m")
		}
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
