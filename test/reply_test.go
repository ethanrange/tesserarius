package test

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/ethanrange/tesserarius/internal/core"
)

func pick[T any](r *rand.Rand, choices ...T) T { return choices[r.IntN(len(choices))] }

func randomText(r *rand.Rand, prefix string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/"
	b := []byte(prefix)
	for range 16 + r.IntN(24) {
		b = append(b, alphabet[r.IntN(len(alphabet))])
	}
	return string(b)
}

// describeReply shows a reply with its tokens; every failure looks alike.
func describeReply(r core.Reply) string {
	switch r := r.(type) {
	case core.Granted:
		refresh := ""
		if t, ok := r.Refresh.Get(); ok {
			refresh = t.Reveal()
		}
		return fmt.Sprintf("granted %s %s %v", r.Access.Reveal(), refresh, r.Lifetime)
	case core.Rejected:
		return "rejected " + r.Code
	}
	return "failed"
}

var expiresIns = []struct {
	json string
	want time.Duration
}{
	{``, core.DefaultLifetime}, {`3600`, time.Hour}, {`"3600"`, time.Hour}, {`0.5`, time.Second / 2},
	{`"1e3"`, 1000 * time.Second}, {`0`, core.DefaultLifetime}, {`-60`, core.DefaultLifetime},
	{`1e300`, core.DefaultLifetime}, {`9223372037`, core.DefaultLifetime}, {`1e-12`, core.DefaultLifetime},
	// Not a number: still a grant, or an already-rotated refresh token would be dropped.
	{`"soon"`, core.DefaultLifetime}, {`true`, core.DefaultLifetime}, {`{}`, core.DefaultLifetime}, {`null`, core.DefaultLifetime},
}

// Replies built from parts, checked against what the parts say parseReply should make of them.
func TestParseReply(t *testing.T) {
	r := newRand(t)
	const n = 20000
	counts := map[string]int{}
	for range n {
		status := 200
		switch r.IntN(8) {
		case 0, 1, 2:
			status = pick(r, 201, 307, 400, 401, 403, 404, 429, 500, 503)
		case 3:
			status = 100 + r.IntN(500)
		}
		access, refresh := pick(r, "", randomText(r, "at-"), randomText(r, "at-"), randomText(r, "at-")), pick(r, "", randomText(r, "rt-"))
		code := pick(r, "", "invalid_grant", "invalid_client")
		badAccess := r.IntN(8) == 0 // not a string
		exp := pick(r, expiresIns...)

		fields := []string{fmt.Sprintf(`"error":%q`, code), fmt.Sprintf(`"access_token":%q`, access), fmt.Sprintf(`"refresh_token":%q`, refresh)}
		if badAccess {
			fields[1] = `"access_token":5`
		}
		if exp.json != "" {
			fields = append(fields, `"expires_in":`+exp.json)
		}
		body := "{" + strings.Join(fields, ",") + "}"
		notJSON := r.IntN(8) == 0
		if notJSON {
			body = pick(r, "", "<html>blocked</html>", `{"access_token":`, "null")
		}

		want, kind := "failed", "failed"
		switch {
		case notJSON:
		case status >= 400 && status < 500 && status != 429 && code != "":
			want, kind = "rejected "+code, "rejected"
		case status != 200 || badAccess || access == "":
		default:
			want, kind = describeReply(core.Granted{Access: core.NewAccessToken(access), Lifetime: exp.want}), "granted"
			if refresh != "" {
				want = describeReply(core.Granted{Access: core.NewAccessToken(access), Refresh: core.Some(core.NewRefreshToken(refresh)), Lifetime: exp.want})
			}
			if exp.want == core.DefaultLifetime {
				kind = "granted with the default lifetime"
			}
		}
		counts[kind]++
		if got := core.ParseReply(status, []byte(body)); describeReply(got) != want {
			t.Fatalf("HTTP %d %s: got %s, want %s", status, body, describeReply(got), want)
		}
	}
	// Each kind's mean is over 1000 of 20000; falling under 400 by chance is below exp(-180).
	for _, kind := range []string{"failed", "rejected", "granted", "granted with the default lifetime"} {
		t.Logf("%-35s %4.1f%%", kind, 100*float64(counts[kind])/n)
		if counts[kind] < 400 {
			t.Errorf("only %d of %d replies were %q", counts[kind], n, kind)
		}
	}
}

// FuzzParseReply: parseReply never panics, and what it returns fits the status.
func FuzzParseReply(f *testing.F) {
	f.Add(200, []byte(`{"access_token":"at1","refresh_token":"rt2","expires_in":"soon"}`))
	f.Add(400, []byte(`{"error":"invalid_grant","error_description":"used"}`))
	f.Add(429, []byte(`{"error":"slow_down"}`))
	f.Fuzz(func(t *testing.T, status int, body []byte) {
		switch r := core.ParseReply(status, body).(type) {
		case core.Granted:
			if status != 200 || r.Access.Reveal() == "" || r.Lifetime <= 0 {
				t.Fatalf("HTTP %d %q: %s", status, body, describeReply(r))
			}
		case core.Rejected:
			if status < 400 || status >= 500 || status == 429 || r.Code == "" {
				t.Fatalf("HTTP %d %q: %s", status, body, describeReply(r))
			}
		case core.RefreshFailed:
			if r.Reason == "" {
				t.Fatalf("HTTP %d %q: no reason", status, body)
			}
		default:
			t.Fatalf("unknown reply %T", r)
		}
	})
}
