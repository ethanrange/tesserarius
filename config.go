//go:build linux || darwin

package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
)

// config is the parsed configuration; see README.md for the environment variables. Each field is
// correct by construction: the rest of the program doesn't check it again.
type config struct {
	tokenURL         httpsURL
	auth             clientAuth
	scope            string // sent with each refresh, unless empty
	resource         string // sent with each refresh (RFC 8707), unless empty
	refreshTokenFile string
	accessTokenFile  string
}

// httpsURL is an absolute https URL, so tokens and the client secret are only sent encrypted.
type httpsURL struct{ text string }

func parseHTTPSURL(text string) (httpsURL, error) {
	if u, err := url.Parse(text); err != nil || u.Scheme != "https" || u.Host == "" {
		return httpsURL{}, errors.New("TESSERARIUS_TOKEN_URL must be an https URL")
	}
	return httpsURL{text}, nil
}

func (u httpsURL) String() string { return u.text }

// clientID is the OAuth client ID. It isn't secret.
type clientID string

// clientAuth is how tesserarius identifies itself to the provider.
type clientAuth interface{ isClientAuth() }

type (
	// publicClient sends client_id in the form, with no secret.
	publicClient struct{ id clientID }
	// postSecret sends client_id and client_secret in the form.
	postSecret struct {
		id     clientID
		secret clientSecret
	}
	// basicSecret sends them as HTTP Basic credentials (RFC 6749 2.3.1).
	basicSecret struct {
		id     clientID
		secret clientSecret
	}
)

func (publicClient) isClientAuth() {}
func (postSecret) isClientAuth()   {}
func (basicSecret) isClientAuth()  {}

// parseClientAuth combines TESSERARIUS_CLIENT_AUTH (method) with the client secret, if there is one.
func parseClientAuth(id clientID, method string, secret option[clientSecret]) (clientAuth, error) {
	s, hasSecret := secret.get()
	switch {
	case (method == "" || method == "post") && !hasSecret:
		return publicClient{id}, nil
	case method == "" || method == "post":
		return postSecret{id, s}, nil
	case method == "basic" && hasSecret:
		return basicSecret{id, s}, nil
	case method == "basic":
		return nil, errors.New("TESSERARIUS_CLIENT_AUTH=basic needs TESSERARIUS_CLIENT_SECRET_FILE")
	}
	return nil, fmt.Errorf("TESSERARIUS_CLIENT_AUTH must be post or basic, not %q", method)
}

// loadConfig reads the configuration from the environment, and the client secret from its file.
func loadConfig() (config, error) {
	tokenURL, err := parseHTTPSURL(os.Getenv("TESSERARIUS_TOKEN_URL"))
	if err != nil {
		return config{}, err
	}
	id := os.Getenv("TESSERARIUS_CLIENT_ID")
	refreshTokenFile := os.Getenv("TESSERARIUS_REFRESH_TOKEN_FILE")
	accessTokenFile := os.Getenv("TESSERARIUS_ACCESS_TOKEN_FILE")
	if id == "" || refreshTokenFile == "" || accessTokenFile == "" {
		return config{}, errors.New("TESSERARIUS_CLIENT_ID, TESSERARIUS_REFRESH_TOKEN_FILE and TESSERARIUS_ACCESS_TOKEN_FILE are required")
	}
	secret := none[clientSecret]()
	if path := os.Getenv("TESSERARIUS_CLIENT_SECRET_FILE"); path != "" {
		s, err := readSecretFile(path)
		if err != nil {
			return config{}, err
		}
		secret = some(clientSecret{s})
	}
	auth, err := parseClientAuth(clientID(id), os.Getenv("TESSERARIUS_CLIENT_AUTH"), secret)
	if err != nil {
		return config{}, err
	}
	return config{
		tokenURL:         tokenURL,
		auth:             auth,
		scope:            os.Getenv("TESSERARIUS_SCOPE"),
		resource:         os.Getenv("TESSERARIUS_RESOURCE"),
		refreshTokenFile: refreshTokenFile,
		accessTokenFile:  accessTokenFile,
	}, nil
}
