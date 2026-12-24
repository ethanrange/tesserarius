package core

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"time"
)

type secret struct {
	_    [0]func() // makes == a compile error; use Equal
	text *string   // a pointer so fmt does not render the unredacted secret from an unexported field
}

const Redacted = "[redacted]"

func newSecret(text string) secret { return secret{text: &text} }

func (s secret) Reveal() string { return *s.text }

func (secret) String() string                { return Redacted }
func (secret) GoString() string              { return Redacted }
func (secret) LogValue() slog.Value          { return slog.StringValue(Redacted) }
func (secret) Format(f fmt.State, verb rune) { fmt.Fprint(f, Redacted) }

type (
	RefreshToken struct{ secret }
	AccessToken  struct{ secret }
	ClientSecret struct{ secret }
)

func NewRefreshToken(text string) RefreshToken { return RefreshToken{newSecret(text)} }
func NewAccessToken(text string) AccessToken   { return AccessToken{newSecret(text)} }
func NewClientSecret(text string) ClientSecret { return ClientSecret{newSecret(text)} }

func (t RefreshToken) Equal(o RefreshToken) bool { return t.Reveal() == o.Reveal() }

type wireReply struct {
	AccessToken      string   `json:"access_token"`
	RefreshToken     string   `json:"refresh_token"`
	ExpiresIn        lifetime `json:"expires_in"`
	Error            string   `json:"error"`
	ErrorDescription string   `json:"error_description"`
}

// An OAuth error on a 4xx other than 429 is final: retrying can get the whole sign-in revoked.
func ParseReply(status int, body []byte) RefreshOutcome {
	w := wireReply{ExpiresIn: lifetime(DefaultLifetime)} // for a reply without expires_in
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
	g := Granted{Access: NewAccessToken(w.AccessToken), Lifetime: time.Duration(w.ExpiresIn)}
	if w.RefreshToken != "" {
		refresh := NewRefreshToken(w.RefreshToken)
		g.Refresh = &refresh
	}
	return g
}

// lifetime is expires_in. It never fails to decode: that would drop an already-rotated refresh token.
type lifetime time.Duration

func (l *lifetime) UnmarshalJSON(b []byte) error {
	*l = lifetime(DefaultLifetime)
	var n json.Number // a number, or a string holding one
	if json.Unmarshal(b, &n) != nil {
		return nil
	}
	seconds, err := n.Float64()
	if err != nil || seconds <= 0 || seconds >= float64(math.MaxInt64/int64(time.Second)) {
		return nil
	}
	if d := time.Duration(seconds * float64(time.Second)); d > 0 { // else under a nanosecond
		*l = lifetime(d)
	}
	return nil
}
