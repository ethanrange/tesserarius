package core

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"time"
)

// Option is a value that may be absent. The zero value is None.
type Option[T any] struct {
	value T
	ok    bool
}

func Some[T any](value T) Option[T] { return Option[T]{value: value, ok: true} }
func None[T any]() Option[T]        { return Option[T]{} }
func (o Option[T]) Get() (T, bool)  { return o.value, o.ok }

// secret is text that prints as [redacted] under every fmt verb and in slog. The text is behind a
// pointer, never written through, because fmt prints a struct's fields without calling their
// methods: it then shows an address rather than the text.
type secret struct{ text *string }

const Redacted = "[redacted]"

func newSecret(text string) secret { return secret{&text} }

// Reveal returns the text, only for sending it to the provider or writing it to a file.
func (s secret) Reveal() string { return *s.text }

func (secret) String() string                { return Redacted }
func (secret) GoString() string              { return Redacted }
func (secret) LogValue() slog.Value          { return slog.StringValue(Redacted) }
func (secret) Format(f fmt.State, verb rune) { fmt.Fprint(f, Redacted) }

// Distinct types, so that one kind of secret can't be passed as another.
type (
	RefreshToken struct{ secret }
	AccessToken  struct{ secret }
	ClientSecret struct{ secret }
)

func NewRefreshToken(text string) RefreshToken { return RefreshToken{newSecret(text)} }
func NewAccessToken(text string) AccessToken   { return AccessToken{newSecret(text)} }
func NewClientSecret(text string) ClientSecret { return ClientSecret{newSecret(text)} }

// wireReply is the part of an RFC 6749 token response that tesserarius reads.
type wireReply struct {
	AccessToken      string          `json:"access_token"`
	RefreshToken     string          `json:"refresh_token"`
	ExpiresIn        json.RawMessage `json:"expires_in"` // decoded alone, so a bad one can't fail the reply
	Error            string          `json:"error"`
	ErrorDescription string          `json:"error_description"`
}

// ParseReply turns the token endpoint's status and body into what happened. An OAuth error on a
// 4xx other than 429 is the provider refusing the refresh token: retrying won't help, and against
// providers that detect reuse it could revoke the whole sign-in.
func ParseReply(status int, body []byte) Reply {
	var w wireReply
	jsonErr := json.Unmarshal(body, &w)
	refused := status >= 400 && status < 500 && status != http.StatusTooManyRequests && w.Error != ""
	switch {
	case refused:
		return Rejected{Code: w.Error, Description: w.ErrorDescription}
	case status != http.StatusOK:
		return RefreshFailed{fmt.Sprintf("token endpoint returned HTTP %d", status)}
	case jsonErr != nil:
		return RefreshFailed{"token endpoint returned unreadable JSON: " + jsonErr.Error()}
	case w.AccessToken == "":
		return RefreshFailed{"token endpoint returned no access_token"}
	}
	g := Granted{Access: NewAccessToken(w.AccessToken), Lifetime: parseLifetime(w.ExpiresIn)}
	if w.RefreshToken != "" {
		g.Refresh = Some(NewRefreshToken(w.RefreshToken))
	}
	return g
}

// parseLifetime reads expires_in: seconds, as a JSON number or a string holding one. Anything else,
// or a value that isn't a positive time.Duration, means DefaultLifetime. The tokens are good either
// way, and failing the reply would drop an already-rotated refresh token.
func parseLifetime(expiresIn json.RawMessage) time.Duration {
	var n json.Number // accepts a number, or a string holding a valid one
	if json.Unmarshal(expiresIn, &n) != nil {
		return DefaultLifetime
	}
	seconds, err := n.Float64()
	if err != nil || seconds <= 0 || seconds >= float64(math.MaxInt64/int64(time.Second)) {
		return DefaultLifetime
	}
	if d := time.Duration(seconds * float64(time.Second)); d > 0 {
		return d
	}
	return DefaultLifetime // under a nanosecond
}
