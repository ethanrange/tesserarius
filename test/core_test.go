package test

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"

	"github.com/ethanrange/tesserarius/internal/core"
)

// Each case the tests look for is reached by over 3.5% of checks: missing one in 1000 has p < 1e-15.
func TestMain(m *testing.M) {
	flag.Parse()
	explicit := os.Getenv("RAPID_CHECKS") != ""
	flag.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == "rapid.checks" })
	if !explicit {
		flag.Set("rapid.checks", "1000")
	}
	os.Exit(m.Run())
}

type step struct {
	cmd core.Command
	ev  core.Event
	at  time.Time
	out core.Transition
}

var duration = rapid.Map(rapid.Int64Range(1, int64(48*time.Hour)), func(n int64) time.Duration { return time.Duration(n) })

// simulate answers the core's commands with drawn outcomes, one draw each so that shrinking can drop steps.
func simulate(t *rapid.T, fraction float64, lifetime time.Duration) []step {
	refreshAt, err := core.NewRefreshFraction(fraction)
	if err != nil {
		t.Fatal(err)
	}
	tokens := []string{"refresh-a", "refresh-b", "refresh-c"} // few, so that rejected ones recur
	read := rapid.SampledFrom(append([]string{"unchanged"}, append(tokens, "unreadable")...))
	var run []step
	reply := rapid.Custom(func(t *rapid.T) core.RefreshOutcome {
		switch rapid.IntRange(0, 2).Draw(t, "reply") {
		case 0:
			g := core.Granted{Access: core.NewAccessToken(fmt.Sprint("access-", len(run))), Lifetime: duration.Draw(t, "lifetime")}
			if rapid.Bool().Draw(t, "rotated") {
				refresh := core.NewRefreshToken(rapid.SampledFrom(tokens).Draw(t, "to"))
				g.Refresh = &refresh
			}
			return g
		case 1:
			return core.Rejected{Code: "invalid_grant"}
		}
		return core.RefreshFailed{Reason: "HTTP 503"}
	})
	file, now := "refresh-a", time.Unix(0, 0)
	s, cmd := core.Start(refreshAt, lifetime)
	for steps := rapid.IntRange(1, 300).Draw(t, "steps"); ; {
		var e core.Event
		switch c := cmd.(type) {
		case core.ReadRefreshToken:
			e = core.TokenUnreadable{Reason: "no such file"}
			if f := read.Draw(t, "file"); f != "unreadable" {
				if f != "unchanged" {
					file = f
				}
				e = core.TokenRead{Token: core.NewRefreshToken(file)}
			}
		case core.PostRefresh:
			e = reply.Draw(t, "reply")
		case core.SaveTokens:
			e = core.SaveFailed{Reason: "disk full"}
			if !rapid.Bool().Draw(t, "save fails") {
				e = core.Saved{}
				if c.Refresh != nil {
					file = c.Refresh.Reveal()
				}
			}
		case core.Wait:
			e, now = core.WaitEnded{}, now.Add(c.Duration)
			if len(run) >= steps {
				e = core.StopRequested{}
			}
		case core.Stop:
			return run
		}
		tr := core.Step(s, e, now)
		run = append(run, step{cmd, e, now, tr})
		s, cmd = tr.Next, tr.Do
	}
}

func describe(c core.Command) string {
	switch c := c.(type) {
	case core.PostRefresh:
		return "refresh with " + c.Token.Reveal()
	case core.SaveTokens:
		refresh := "no refresh token"
		if c.Refresh != nil {
			refresh = c.Refresh.Reveal()
		}
		return "save " + refresh + " and " + c.Access.Reveal()
	case core.Wait:
		return "wait " + c.Duration.String()
	}
	return fmt.Sprintf("%#v", c) // holds no tokens
}

// check derives, from the history alone, the command each event requires.
func check(fraction float64, lifetime time.Duration, run []step, reached func(string)) error {
	var unsaved *core.Granted
	var grantedAt time.Time
	dead := ""          // the token last rejected since the last save
	failures := 0       // since the last save
	saveFailed := false // since the last grant
	for i, st := range run {
		var want core.Command
		switch e := st.ev.(type) {
		case core.TokenRead: // never present a rejected token again
			want = core.PostRefresh{Token: e.Token}
			if e.Token.Reveal() == dead {
				want = core.Wait{Duration: core.Recheck}
				reached("skipped the rejected token")
			} else if dead != "" {
				reached("presented a new token after a rejection")
			}
		case core.TokenUnreadable:
			want = core.Wait{Duration: core.Recheck}
			reached("token file unreadable")
		case core.Rejected:
			want, dead = core.Wait{Duration: core.Recheck}, st.cmd.(core.PostRefresh).Token.Reveal()
		case core.Granted: // save at once, the refresh token together with the access token
			want = core.SaveTokens{Refresh: e.Refresh, Access: e.Access}
			unsaved, grantedAt, saveFailed = &e, st.at, false
			if e.Refresh != nil {
				reached("granted a new refresh token")
			} else {
				reached("granted without a new refresh token")
			}
		case core.RefreshFailed, core.SaveFailed: // back off from RetryMin, doubling, to RetryMax
			want = core.Wait{Duration: min(core.RetryMin<<min(failures, 10), core.RetryMax)}
			failures++
			_, saveFailed = e.(core.SaveFailed)
			if want == core.Command(core.Wait{Duration: core.RetryMax}) {
				reached("backed off to RetryMax")
			}
		case core.Saved: // refresh at the fraction of the lifetime, counted from the grant
			g := unsaved
			if lifetime > 0 {
				g = &core.Granted{Lifetime: lifetime}
				reached("lifetime set in the config")
			}
			w, ok := st.out.Do.(core.Wait)
			if !ok {
				return fmt.Errorf("step %d: after a save the core does %s, want a wait", i, describe(st.out.Do))
			}
			if err := checkRefreshDue(g.Lifetime, fraction, st.at.Sub(grantedAt), w.Duration); err != nil {
				return fmt.Errorf("step %d: %v", i, err)
			}
			want = w
			if g.Lifetime > math.MaxInt64-1000 && fraction == 1 {
				reached("saved a lifetime near the Duration limit at fraction 1")
			}
			if saveFailed {
				reached("saved after a failed save")
			}
			if want == core.Command(core.Wait{}) {
				reached("refresh due at once after a save")
			}
			unsaved, dead, failures = nil, "", 0
		case core.WaitEnded: // never refresh while tokens are unsaved: save them again
			want = core.ReadRefreshToken{}
			if unsaved != nil {
				want = core.SaveTokens{Refresh: unsaved.Refresh, Access: unsaved.Access}
			}
		case core.StopRequested: // stop, saying so if new tokens are lost
			want = core.Stop{}
			lost := unsaved != nil
			warned := len(st.out.Log) == 1 && strings.Contains(st.out.Log[0].Msg, "could not be saved")
			if lost != warned {
				return fmt.Errorf("step %d stops with tokens unsaved %v, logging %v", i, lost, st.out.Log)
			}
			if lost {
				reached("stopped with tokens unsaved")
			} else {
				reached("stopped with nothing unsaved")
			}
		}
		if got := describe(st.out.Do); got != describe(want) {
			return fmt.Errorf("step %d: after %T the core does %s, want %s", i, st.ev, got, describe(want))
		}
	}
	return nil
}

// checkRefreshDue checks a post-save wait: the refresh is due at lifetime*fraction after the grant,
// within float64 rounding, and never after the lifetime ends.
func checkRefreshDue(lifetime time.Duration, fraction float64, elapsed, wait time.Duration) error {
	exact, _ := new(big.Float).SetPrec(200).Mul(new(big.Float).SetInt64(int64(lifetime)), big.NewFloat(fraction)).Float64()
	tolerance := exact*0x1p-50 + 1
	if wait > 0 {
		if due := wait + elapsed; due > lifetime || math.Abs(float64(due)-exact) > tolerance {
			return fmt.Errorf("the refresh is due %v after the grant, want %v of %v", due, fraction, lifetime)
		}
	} else if float64(elapsed) < exact-tolerance {
		return fmt.Errorf("it refreshes at once %v after the grant, but %v of %v isn't over", elapsed, fraction, lifetime)
	}
	return nil
}

// Tests that, over generated runs, the core issues exactly the command each event requires.
func TestStep(t *testing.T) {
	reached := map[string]bool{}
	rapid.Check(t, func(t *rapid.T) {
		fraction := rapid.OneOf(rapid.Just(1.0), rapid.Float64Range(1e-6, 1)).Draw(t, "fraction")
		// Near the limit, float64(lifetime) rounds up past what a Duration holds.
		nearLimit := rapid.Map(rapid.Int64Range(math.MaxInt64-1000, math.MaxInt64), func(n int64) time.Duration { return time.Duration(n) })
		lifetime := rapid.OneOf(rapid.Just(time.Duration(0)), duration, nearLimit).Draw(t, "lifetime override")
		run := simulate(t, fraction, lifetime)
		if err := check(fraction, lifetime, run, func(c string) { reached[c] = true }); err != nil {
			var trace strings.Builder
			for _, st := range run {
				fmt.Fprintf(&trace, "\n%T at %v: %s", st.ev, st.at.Sub(time.Unix(0, 0)), describe(st.out.Do))
			}
			t.Fatalf("%v%s", err, trace.String())
		}
	})
	for _, c := range []string{"skipped the rejected token", "presented a new token after a rejection",
		"token file unreadable", "granted a new refresh token", "granted without a new refresh token",
		"backed off to RetryMax", "saved after a failed save", "refresh due at once after a save",
		"saved a lifetime near the Duration limit at fraction 1", "stopped with tokens unsaved", "stopped with nothing unsaved",
		"lifetime set in the config"} {
		if !reached[c] {
			t.Errorf("no run reached %q", c)
		}
	}
}

// Tests that tokens never appear when printed or logged, alone or inside a state.
func TestSecretsAreRedacted(t *testing.T) {
	f, _ := core.NewRefreshFraction(0.8)
	s, _ := core.Start(f, 0)
	rapid.Check(t, func(t *rapid.T) {
		text := token.Draw(t, "secret")
		rt, at := core.NewRefreshToken(text), core.NewAccessToken(text)
		refreshing := core.Step(s, core.TokenRead{Token: rt}, time.Unix(0, 0))
		saving := core.Step(refreshing.Next, core.Granted{Access: at, Refresh: &rt, Lifetime: time.Hour}, time.Unix(0, 0))
		var out bytes.Buffer
		text1, json1 := slog.New(slog.NewTextHandler(&out, nil)), slog.New(slog.NewJSONHandler(&out, nil))
		for _, v := range []any{rt, at, core.NewClientSecret(text), &rt, refreshing, saving} {
			for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
				fmt.Fprintf(&out, verb, v)
			}
			text1.Info("m", "v", v)
			json1.Info("m", "v", v)
			b, _ := json.Marshal(v)
			out.Write(b)
		}
		if strings.Contains(out.String(), text) || strings.Contains(out.String(), fmt.Sprintf("%x", text)) {
			t.Fatalf("a secret was printed:\n%s", out.String())
		}
	})
}
