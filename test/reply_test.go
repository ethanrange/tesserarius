package test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/ethanrange/tesserarius/internal/core"
)

var token = rapid.StringOfN(rapid.RuneFrom([]rune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/")), 16, 40, -1)

func describeReply(r core.RefreshOutcome) string {
	switch r := r.(type) {
	case core.Granted:
		refresh := ""
		if r.Refresh != nil {
			refresh = r.Refresh.Reveal()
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

// Tests that each generated reply is parsed as granted, rejected or failed, as its parts say it should be.
func TestParseReply(t *testing.T) {
	reached := map[string]bool{}
	rapid.Check(t, func(t *rapid.T) {
		status := rapid.OneOf(rapid.Just(200), rapid.SampledFrom([]int{400, 401, 429, 500}), rapid.IntRange(100, 599)).Draw(t, "status")
		access := rapid.OneOf(token, rapid.Just("")).Draw(t, "access_token")
		refresh := rapid.OneOf(token, rapid.Just("")).Draw(t, "refresh_token")
		code := rapid.SampledFrom([]string{"", "invalid_grant", "invalid_client"}).Draw(t, "error")
		exp := rapid.SampledFrom(expiresIns).Draw(t, "expires_in")
		badAccess := rapid.Bool().Draw(t, "access_token is a number")

		fields := []string{fmt.Sprintf(`"error":%q`, code), fmt.Sprintf(`"access_token":%q`, access), fmt.Sprintf(`"refresh_token":%q`, refresh)}
		if badAccess {
			fields[1] = `"access_token":5`
		}
		if exp.json != "" {
			fields = append(fields, `"expires_in":`+exp.json)
		}
		body := rapid.OneOf(rapid.Just("{"+strings.Join(fields, ",")+"}"), rapid.SampledFrom([]string{"", "<html>blocked</html>", `{"access_token":`, "null"})).Draw(t, "body")

		want := "failed"
		switch {
		case !strings.HasPrefix(body, `{"error"`):
		case status >= 400 && status < 500 && status != 429 && code != "":
			want = "rejected " + code
		case status != 200 || badAccess || access == "":
		default:
			g := core.Granted{Access: core.NewAccessToken(access), Lifetime: exp.want}
			if refresh != "" {
				rt := core.NewRefreshToken(refresh)
				g.Refresh = &rt
			}
			want = describeReply(g)
		}
		got := describeReply(core.ParseReply(status, []byte(body)))
		if got != want {
			t.Fatalf("got %s, want %s", got, want)
		}
		reached[strings.Fields(got)[0]] = true
	})
	for _, kind := range []string{"failed", "rejected", "granted"} {
		if !reached[kind] {
			t.Errorf("no reply was %s", kind)
		}
	}
}

// Tests that arbitrary replies never crash the parser, and that what it returns fits the status.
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
