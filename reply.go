//go:build linux || darwin

package main

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"time"
)

// wireReply is the part of an RFC 6749 token response that tesserarius reads.
type wireReply struct {
	AccessToken      string          `json:"access_token"`
	RefreshToken     string          `json:"refresh_token"`
	ExpiresIn        json.RawMessage `json:"expires_in"` // decoded by parseLifetime, so a bad one can't fail the reply
	Error            string          `json:"error"`
	ErrorDescription string          `json:"error_description"`
}

// parseReply turns the token endpoint's HTTP status and body into what happened.
//
// An OAuth error on a 4xx other than 429 is the provider refusing the refresh token. Retrying won't
// help, and against providers that detect reuse it could revoke the whole sign-in, so it is
// rejected rather than refreshFailed. Everything else that isn't a usable 200 is refreshFailed.
func parseReply(status int, body []byte) reply {
	var w wireReply
	jsonErr := json.Unmarshal(body, &w)
	refused := status >= 400 && status < 500 && status != http.StatusTooManyRequests && w.Error != ""
	switch {
	case refused:
		return rejected{code: w.Error, description: w.ErrorDescription}
	case status != http.StatusOK:
		return refreshFailed{fmt.Sprintf("token endpoint returned HTTP %d", status)}
	case jsonErr != nil:
		return refreshFailed{"token endpoint returned unreadable JSON: " + jsonErr.Error()}
	case w.AccessToken == "":
		return refreshFailed{"token endpoint returned no access_token"}
	}
	return granted{
		access:   accessToken{newSecret(w.AccessToken)},
		refresh:  optionalRefreshToken(w.RefreshToken),
		lifetime: parseLifetime(w.ExpiresIn),
	}
}

// optionalRefreshToken is the new refresh token, or none if the provider didn't send one.
func optionalRefreshToken(text string) option[refreshToken] {
	if text == "" {
		return none[refreshToken]()
	}
	return some(refreshToken{newSecret(text)})
}

// maxLifetimeSeconds is the most seconds a time.Duration can hold.
const maxLifetimeSeconds = float64(math.MaxInt64 / int64(time.Second))

// parseLifetime reads expires_in, in seconds: a JSON number, or a string holding one, such as
// "3600". If it is missing, isn't a number, or isn't a positive duration that fits a time.Duration,
// the access token is taken to last defaultLifetime. The tokens are good either way, so a bad
// expires_in must not turn a grant into a failure: that would drop an already-rotated refresh token.
func parseLifetime(expiresIn json.RawMessage) time.Duration {
	var number json.Number // accepts a number, or a string holding a valid one
	if err := json.Unmarshal(expiresIn, &number); err != nil {
		return defaultLifetime
	}
	seconds, err := number.Float64()
	if err != nil || seconds <= 0 || seconds >= maxLifetimeSeconds {
		return defaultLifetime
	}
	if d := time.Duration(seconds * float64(time.Second)); d > 0 {
		return d
	}
	return defaultLifetime // under a nanosecond
}
