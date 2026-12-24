package test

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/ethanrange/tesserarius/internal/core"
)

var seed = flag.Uint64("seed", 0, "seed for the generated tests; 0 picks one at random")

func newRand(t *testing.T) *rand.Rand {
	s := *seed
	if s == 0 {
		s = rand.Uint64()
	}
	t.Logf("replay with: go test ./test -run '^%s$' -args -seed=%d", t.Name(), s)
	return rand.New(rand.NewPCG(s, s))
}

type step struct {
	cmd core.Command
	ev  core.Event
	at  time.Time
	out core.Transition
}

var pool = []string{"refresh-a", "refresh-b", "refresh-c"} // so tokens recur, rejected ones too

// Each run draws its own fraction and bias, so runs cover very different regimes.
func generate(r *rand.Rand) (float64, time.Duration, []step) {
	fraction := 1 - r.Float64() // in (0, 1]
	switch r.IntN(4) {
	case 0:
		fraction = 1
	case 1:
		fraction = math.Pow(10, -2-4*r.Float64())
	}
	refreshAt, err := core.NewRefreshFraction(fraction)
	if err != nil {
		panic(err)
	}
	p := r.Float64
	signIn, readFails, grants, rejects, rotates, saveFails, stops := 0.5*p(), 0.3*p(), p(), p(), p(), p(), 0.1*p()
	chance := func(q float64) bool { return r.Float64() < q }
	upTo := func(d time.Duration) time.Duration { return time.Duration(r.Int64N(int64(d) + 1)) }
	minted := 0
	mint := func(prefix string) string { minted++; return fmt.Sprintf("%s-%d", prefix, minted) }
	someRefresh := func() string {
		if chance(0.5) {
			return pool[r.IntN(len(pool))]
		}
		return mint("refresh")
	}
	someLifetime := func() time.Duration {
		lifetimes := []time.Duration{1 + upTo(10*time.Second), core.DefaultLifetime, time.Hour, 1 + upTo(24*time.Hour),
			1 + upTo(time.Duration(math.MaxInt64/int64(time.Second))*time.Second), // as long as expires_in allows
			math.MaxInt64 - upTo(time.Microsecond)}                                // as long as the override allows
		return lifetimes[r.IntN(len(lifetimes))]
	}
	var lifetime time.Duration // zero: use the provider's
	if chance(0.5) {
		lifetime = someLifetime()
	}
	file, now := pool[0], time.Unix(0, 0)
	s, cmd := core.Start(refreshAt, lifetime)
	var run []step
	for len(run) < 300 {
		var e core.Event
		took := upTo(time.Millisecond)
		switch c := cmd.(type) {
		case core.ReadRefreshToken:
			if chance(signIn) {
				file = someRefresh()
			}
			e = core.TokenRead{Token: core.NewRefreshToken(file)}
			if chance(readFails) {
				e = core.TokenUnreadable{Reason: "no such file"}
			}
		case core.PostRefresh:
			took = upTo(8 * time.Second)
			switch {
			case chance(grants):
				g := core.Granted{Access: core.NewAccessToken(mint("access")), Lifetime: someLifetime()}
				if chance(rotates) {
					refresh := core.NewRefreshToken(someRefresh())
					g.Refresh = &refresh
				}
				e = g
			case chance(rejects):
				e = core.Rejected{Code: "invalid_grant"}
			default:
				e = core.RefreshFailed{Reason: "HTTP 503"}
			}
		case core.SaveTokens:
			e = core.SaveFailed{Reason: "disk full"}
			if !chance(saveFails) {
				e = core.Saved{}
				if c.Refresh != nil {
					file = c.Refresh.Reveal()
				}
			}
		case core.Wait:
			e, took = core.WaitEnded{}, c.Duration
			if chance(stops) {
				e, took = core.StopRequested{}, upTo(c.Duration)
			}
		case core.Stop:
			return fraction, lifetime, run
		}
		now = now.Add(took)
		t := core.Step(s, e, now)
		run = append(run, step{cmd, e, now, t})
		s, cmd = t.Next, t.Do
	}
	return fraction, lifetime, run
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
			if g.Lifetime > math.MaxInt64-time.Microsecond {
				reached("saved a lifetime near the Duration limit")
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

func TestStep(t *testing.T) {
	r := newRand(t)
	const runs = 2000
	counts := map[string]int{}
	for i := range runs {
		reached := map[string]bool{}
		fraction, lifetime, run := generate(r)
		switch {
		case fraction == 1:
			reached["fraction exactly 1"] = true
		case fraction <= 0.01:
			reached["fraction 0.01 or under"] = true
		}
		if fraction <= 0.33 {
			reached["fraction 0.33 or under"] = true
		}
		if err := check(fraction, lifetime, run, func(c string) { reached[c] = true }); err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
		for c := range reached {
			counts[c]++
		}
	}
	// Chernoff: a case reached by over a fifth of runs falls under a tenth with p < 2e-22.
	for _, c := range []string{"skipped the rejected token", "presented a new token after a rejection",
		"token file unreadable", "granted a new refresh token", "granted without a new refresh token",
		"backed off to RetryMax", "saved after a failed save", "refresh due at once after a save",
		"fraction exactly 1", "fraction 0.01 or under", "fraction 0.33 or under", "saved a lifetime near the Duration limit",
		"stopped with tokens unsaved", "stopped with nothing unsaved", "lifetime set in the config"} {
		t.Logf("%-42s %4.1f%%", c, 100*float64(counts[c])/runs)
		if counts[c] < runs/10 {
			t.Errorf("only %d of %d runs reached %q", counts[c], runs, c)
		}
	}
}

func TestSecretsAreRedacted(t *testing.T) {
	r := newRand(t)
	for range 100 {
		text := randomText(r, "")
		rt, at := core.NewRefreshToken(text), core.NewAccessToken(text)
		f, _ := core.NewRefreshFraction(0.8)
		s, _ := core.Start(f, 0)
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
	}
}
