//go:build linux || darwin

package main

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

// A generated reply: a status and a body built from parts, together with what parseReply should
// make of it, worked out from the parts rather than by decoding the body.
type generatedReply struct {
	status int
	body   string
	want   string // describeEvent of the expected result, or "refresh failed" for any failure
	kind   string // for counting cases
	tokens []string
}

var otherStatuses = []int{201, 204, 301, 307, 400, 400, 401, 401, 403, 404, 429, 500, 503}

// jsonField is one key's fragment of the body, and what it means.
type jsonField struct {
	fragment string // empty if the key is absent
	text     string // the string value, if it is one
	badType  bool   // a value that can't be decoded into the field
}

func pick[T any](r *rand.Rand, choices ...T) T { return choices[r.IntN(len(choices))] }

func randomTokenText(r *rand.Rand, prefix string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/"
	var b strings.Builder
	b.WriteString(prefix)
	for range 16 + r.IntN(24) {
		b.WriteByte(alphabet[r.IntN(len(alphabet))])
	}
	return b.String()
}

func stringField(key, text string) jsonField {
	return jsonField{fragment: fmt.Sprintf("%q:%q", key, text), text: text}
}

// randomExpiresIn is an expires_in fragment and the lifetime it should give.
func randomExpiresIn(r *rand.Rand) (jsonField, time.Duration) {
	n := 1 + r.Int64N(1_000_000)
	seconds := time.Duration(n) * time.Second
	switch r.IntN(10) {
	case 0:
		return jsonField{}, defaultLifetime
	case 1:
		return jsonField{fragment: fmt.Sprintf(`"expires_in":%d`, n)}, seconds
	case 2:
		return jsonField{fragment: fmt.Sprintf(`"expires_in":"%d"`, n)}, seconds // as a string
	case 3:
		return jsonField{fragment: fmt.Sprintf(`"expires_in":%d.5`, n)}, seconds + time.Second/2
	case 4:
		return jsonField{fragment: fmt.Sprintf(`"expires_in":"%de3"`, n%1000+1)}, time.Duration(n%1000+1) * 1000 * time.Second
	case 5:
		return jsonField{fragment: pick(r, `"expires_in":0`, `"expires_in":"0"`, `"expires_in":-60`)}, defaultLifetime
	case 6:
		return jsonField{fragment: pick(r, `"expires_in":1e300`, `"expires_in":1e-12`, `"expires_in":9223372037`)}, defaultLifetime
	case 7:
		// Not a number: the tokens must still be saved, or an already-rotated refresh token is lost.
		return jsonField{fragment: pick(r, `"expires_in":"soon"`, `"expires_in":true`, `"expires_in":[]`,
			`"expires_in":{}`, `"expires_in":null`, `"expires_in":""`)}, defaultLifetime
	default:
		return jsonField{fragment: `"expires_in":3600`}, time.Hour
	}
}

func randomReply(r *rand.Rand) generatedReply {
	g := generatedReply{status: 200}
	switch r.IntN(8) {
	case 0, 1, 2:
		g.status = pick(r, otherStatuses...)
	case 3:
		g.status = 100 + r.IntN(500)
	}
	if r.IntN(8) == 0 {
		g.body = pick(r, "", "<html>blocked</html>", "not json", `{"access_token":`, "null", `["access_token"]`)
		g.want, g.kind = "refresh failed", "not a JSON object"
		return g
	}

	var errCode, errDesc, access, refresh jsonField
	switch r.IntN(3) {
	case 0:
		errCode = stringField("error", pick(r, "invalid_grant", "invalid_client", "unauthorized_client", "slow_down"))
		if r.IntN(2) == 0 {
			errDesc = stringField("error_description", "the refresh token is no longer valid")
		}
	case 1:
		errCode = stringField("error", "")
	}
	switch r.IntN(6) {
	case 0:
	case 1:
		access = stringField("access_token", "")
	case 2:
		access = jsonField{fragment: `"access_token":5`, badType: true}
	default:
		access = stringField("access_token", randomTokenText(r, "at-"))
	}
	switch r.IntN(3) {
	case 0:
	case 1:
		refresh = stringField("refresh_token", "")
	default:
		refresh = stringField("refresh_token", randomTokenText(r, "rt-"))
	}
	expiresIn, lifetime := randomExpiresIn(r)

	// The error comes first, so whether a later field can't be decoded doesn't matter to it.
	var fragments []string
	for _, f := range []jsonField{errCode, errDesc, access, refresh, expiresIn} {
		if f.fragment != "" {
			fragments = append(fragments, f.fragment)
		}
	}
	g.body = "{" + strings.Join(fragments, ",") + "}"
	g.tokens = []string{access.text, refresh.text}

	is4xx := g.status >= 400 && g.status < 500 && g.status != 429
	switch {
	case is4xx && errCode.text != "":
		g.want, g.kind = describeEvent(rejected{code: errCode.text}), "rejected"
	case g.status != 200:
		g.want, g.kind = "refresh failed", "not HTTP 200"
	case access.badType || expiresIn.badType:
		g.want, g.kind = "refresh failed", "a field of the wrong type"
	case access.text == "":
		g.want, g.kind = "refresh failed", "no access token"
	default:
		g.want = describeEvent(granted{
			access:   newAccessToken(access.text),
			refresh:  optionalRefreshToken(refresh.text),
			lifetime: lifetime,
		})
		g.kind = "granted"
		if lifetime == defaultLifetime {
			g.kind = "granted with the default lifetime"
		}
	}
	return g
}

// describeReply is describeEvent, with every failure alike.
func describeReply(r reply) string {
	if _, ok := r.(refreshFailed); ok {
		return "refresh failed"
	}
	return describeEvent(r)
}

func TestParseReply(t *testing.T) {
	r := newRand(t)
	const n = 20000
	kinds := map[string]int{}
	for range n {
		g := randomReply(r)
		kinds[g.kind]++
		got := parseReply(g.status, []byte(g.body))
		if describeReply(got) != g.want {
			t.Fatalf("HTTP %d %s: got %s, want %s", g.status, g.body, describeEvent(got), g.want)
		}
		if e, ok := got.(rejected); ok && !strings.Contains(g.body, e.description) {
			t.Fatalf("HTTP %d %s: description %q", g.status, g.body, e.description)
		}
		if f, ok := got.(refreshFailed); ok {
			for _, tok := range g.tokens {
				if tok != "" && strings.Contains(f.reason, tok) {
					t.Fatalf("HTTP %d %s: the reason %q contains a token", g.status, g.body, f.reason)
				}
			}
		}
	}
	// Each kind's expected count is over 1000. Falling under 400 by chance has probability below
	// exp(-1000*0.6²/2) ≈ 1e-78.
	for _, kind := range []string{"rejected", "not HTTP 200", "a field of the wrong type", "no access token",
		"granted", "granted with the default lifetime", "not a JSON object"} {
		t.Logf("%-35s %5.1f%%", kind, 100*float64(kinds[kind])/n)
		if kinds[kind] < 400 {
			t.Errorf("only %d of %d replies were %q", kinds[kind], n, kind)
		}
	}
}

// FuzzParseReply checks that parseReply never panics and that whatever it returns is consistent
// with the status. Run it with go test -fuzz=FuzzParseReply.
func FuzzParseReply(f *testing.F) {
	for _, seed := range []struct {
		status int
		body   string
	}{
		{200, `{"access_token":"at1","refresh_token":"rt2","expires_in":600}`},
		{200, `{"access_token":"at1","expires_in":"3600"}`},
		{200, `{"access_token":"at1","expires_in":1e400}`},
		{200, `{"access_token":"at1","refresh_token":"rt2","expires_in":"soon"}`},
		{200, `{"refresh_token":"rt2"}`},
		{200, `not json`},
		{400, `{"error":"invalid_grant","error_description":"used"}`},
		{401, `{"error":"invalid_client"}`},
		{429, `{"error":"slow_down"}`},
		{503, `{"error":"temporarily_unavailable"}`},
		{403, `<html>blocked</html>`},
		{307, ``},
	} {
		f.Add(seed.status, []byte(seed.body))
	}
	f.Fuzz(func(t *testing.T, status int, body []byte) {
		got := parseReply(status, body)
		switch r := got.(type) {
		case granted:
			if status != 200 || r.access.reveal() == "" || r.lifetime <= 0 {
				t.Fatalf("HTTP %d %q: %s", status, body, describeEvent(r))
			}
			if refresh, ok := r.refresh.get(); ok && refresh.reveal() == "" {
				t.Fatalf("HTTP %d %q: an empty new refresh token", status, body)
			}
		case rejected:
			if status < 400 || status >= 500 || status == 429 || r.code == "" {
				t.Fatalf("HTTP %d %q: %s", status, body, describeEvent(r))
			}
		case refreshFailed:
			if r.reason == "" {
				t.Fatalf("HTTP %d %q: no reason", status, body)
			}
		default:
			t.Fatalf("HTTP %d %q: unknown reply %T", status, body, got)
		}
		if again := parseReply(status, body); describeEvent(again) != describeEvent(got) {
			t.Fatalf("HTTP %d %q: %s, then %s", status, body, describeEvent(got), describeEvent(again))
		}
	})
}
