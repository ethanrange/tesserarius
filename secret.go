//go:build linux || darwin

package main

import (
	"fmt"
	"log/slog"
)

// redacted is what a secret prints as, wherever it is printed or logged.
const redacted = "[redacted]"

// secret is text that must never be printed or logged. Every fmt verb and slog print redacted.
//
// The text sits behind a pointer, which is never written through, because fmt prints a struct
// that contains a secret field by field without calling the secret's methods. It then shows an
// address rather than the text.
type secret struct{ text *string }

func newSecret(text string) secret { return secret{text: &text} }

// reveal returns the text, for sending to the provider or writing to a file. Nothing else may.
func (s secret) reveal() string { return *s.text }

func (secret) String() string                { return redacted }
func (secret) GoString() string              { return redacted }
func (secret) LogValue() slog.Value          { return slog.StringValue(redacted) }
func (secret) Format(f fmt.State, verb rune) { fmt.Fprint(f, redacted) }
func (secret) MarshalText() ([]byte, error)  { return []byte(redacted), nil }

// The three kinds of secret are distinct types, so one can't be passed where another is expected.
// Each gets the redacting methods above from the secret it embeds.

// refreshToken is the provider's single-use refresh token.
type refreshToken struct{ secret }

// accessToken is what the reader gets.
type accessToken struct{ secret }

// clientSecret authenticates tesserarius to the provider.
type clientSecret struct{ secret }

// sameAs reports whether two refresh tokens have the same text.
func (t refreshToken) sameAs(other refreshToken) bool { return t.reveal() == other.reveal() }
