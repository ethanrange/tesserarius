//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// Logging or printing a secret by accident, on its own or inside any value that holds one, shows
// a placeholder. This is checked for every fmt verb that prints values, both slog handlers and
// encoding/json, over random secret texts.
func TestSecretsAreRedacted(t *testing.T) {
	r := newRand(t)
	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T"}
	for range 200 {
		text := randomTokenText(r, "")
		rt, at := newRefreshToken(text), newAccessToken(text)
		cs := clientSecret{newSecret(text)}
		holders := []any{
			rt, at, cs, &rt, some(rt),
			tokenRead{rt},
			granted{access: at, refresh: some(rt), lifetime: time.Hour},
			saveTokens{refresh: some(rt), access: at},
			postRefresh{rt},
			state{phase: waitingToSave{unsaved{refresh: some(rt), access: at}}, lastRejected: some(rt)},
			transition{next: state{phase: refreshing{rt}}, do: postRefresh{rt}},
			postSecret{id: "client", secret: cs},
			config{auth: basicSecret{id: "client", secret: cs}},
		}
		for _, h := range holders {
			var out bytes.Buffer
			for _, verb := range verbs {
				fmt.Fprintf(&out, verb+"\n", h)
			}
			fmt.Fprintln(&out, h, errors.New(fmt.Sprint(h)))
			for _, handler := range []slog.Handler{slog.NewTextHandler(&out, nil), slog.NewJSONHandler(&out, nil)} {
				slog.New(handler).Info("msg", "value", h)
				slog.New(handler).LogAttrs(context.Background(), slog.LevelInfo, "msg", slog.Any("value", h))
			}
			b, _ := json.Marshal(h)
			out.Write(b)
			for _, leak := range []string{text, hex.EncodeToString([]byte(text)), strings.ToUpper(hex.EncodeToString([]byte(text)))} {
				if strings.Contains(out.String(), leak) {
					t.Fatalf("%T printed its secret:\n%s", h, out.String())
				}
			}
		}
		if !strings.Contains(fmt.Sprint(rt), redacted) {
			t.Fatalf("a refresh token prints as %q, not the placeholder", fmt.Sprint(rt))
		}
		if rt.reveal() != text || !rt.sameAs(newRefreshToken(text)) {
			t.Fatal("reveal or sameAs lost the text")
		}
	}
}
