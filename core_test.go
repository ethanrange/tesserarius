//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

// The core is tested by generating runs: start, then answer each command with an event that
// command can produce, under a bias drawn afresh for each run, and feed it to step. Each property
// is checked over every run, and the core is compared with a reference model of the loop it
// replaced. The runs are generated, never filtered, and the tests count how often each interesting
// case comes up, so a generator that stops reaching a branch fails the test.

var seedFlag = flag.Uint64("seed", 0, "seed for the generated tests; 0 picks one at random")

// newRand returns the test's random source. The seed is logged, so a failure can be replayed.
func newRand(t *testing.T) *rand.Rand {
	seed := *seedFlag
	if seed == 0 {
		seed = rand.Uint64()
	}
	t.Logf("seed %d; replay with: go test -run '^%s$' -args -seed=%d", seed, t.Name(), seed)
	return rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
}

const (
	runsPerTest = 2000
	maxSteps    = 300
)

// record is one step of a generated run.
type record struct {
	answered command // the command that event answers
	event    event
	at       time.Time
	before   state
	result   transition
}

// genRun is a generated run: start's command, then each step.
type genRun struct {
	first   command
	records []record
}

// bias is the shape of one run. Drawing it afresh for each run covers very different regimes: a
// provider that mostly fails, a disk that is often full, a user who signs in again often.
type bias struct {
	signIn    float64 // per read: a new refresh token has been written to the file
	readFails float64 // per read
	grants    float64 // per refresh
	rejects   float64 // per refresh that isn't granted; the rest fail
	rotates   float64 // per grant: it comes with a new refresh token
	saveFails float64 // per save
	stops     float64 // per wait
}

func randomBias(r *rand.Rand) bias {
	return bias{
		signIn:    0.5 * r.Float64(),
		readFails: 0.3 * r.Float64(),
		grants:    r.Float64(),
		rejects:   r.Float64(),
		rotates:   r.Float64(),
		saveFails: r.Float64(),
		stops:     0.1 * r.Float64(),
	}
}

// world is what the generator knows outside the core: the refresh token file and the clock.
type world struct {
	file   string // the refresh token file's text
	now    time.Time
	minted int // tokens made so far, for unique names
}

// A few refresh token names recur, so that sign-ins and rotations often bring back a token seen
// before, including one that was rejected.
var tokenPool = []string{"refresh-token-a", "refresh-token-b", "refresh-token-c"}

func chance(r *rand.Rand, p float64) bool { return r.Float64() < p }

func upTo(r *rand.Rand, d time.Duration) time.Duration { return time.Duration(r.Int64N(int64(d) + 1)) }

// someToken is a refresh token from the pool, or a new one.
func someToken(r *rand.Rand, w world) (string, world) {
	if chance(r, 0.5) {
		return tokenPool[r.IntN(len(tokenPool))], w
	}
	w.minted++
	return fmt.Sprintf("refresh-token-%d", w.minted), w
}

func newRefreshToken(text string) refreshToken { return refreshToken{newSecret(text)} }
func newAccessToken(text string) accessToken   { return accessToken{newSecret(text)} }

// randomLifetime mixes short lifetimes, which are often over by the time a slow save finishes,
// with the default and long ones.
func randomLifetime(r *rand.Rand) time.Duration {
	switch r.IntN(4) {
	case 0:
		return 1 + upTo(r, 10*time.Second)
	case 1:
		return defaultLifetime
	case 2:
		return time.Hour
	default:
		return 1 + upTo(r, 24*time.Hour)
	}
}

// answer is what happens when the shell runs cmd, and how long it takes. Every token is a new
// value, even when its text was seen before, so the core must compare tokens by their text.
func answer(r *rand.Rand, b bias, w world, cmd command) (event, time.Duration, world) {
	switch c := cmd.(type) {
	case readRefreshToken:
		if chance(r, b.signIn) {
			var text string
			text, w = someToken(r, w)
			w.file = text
		}
		if chance(r, b.readFails) {
			return tokenUnreadable{"open refresh_token: no such file or directory"}, upTo(r, time.Millisecond), w
		}
		return tokenRead{newRefreshToken(w.file)}, upTo(r, time.Millisecond), w
	case postRefresh:
		took := upTo(r, requestTimeout)
		switch {
		case chance(r, b.grants):
			w.minted++
			g := granted{
				access:   newAccessToken(fmt.Sprintf("access-token-%d", w.minted)),
				refresh:  none[refreshToken](),
				lifetime: randomLifetime(r),
			}
			if chance(r, b.rotates) {
				var text string
				text, w = someToken(r, w)
				g.refresh = some(newRefreshToken(text))
			}
			return g, took, w
		case chance(r, b.rejects):
			return rejected{code: "invalid_grant", description: "refresh token already used"}, took, w
		default:
			return refreshFailed{"token endpoint returned HTTP 503"}, took, w
		}
	case saveTokens:
		if chance(r, b.saveFails) {
			return saveFailed{"no space left on device"}, upTo(r, 50*time.Millisecond), w
		}
		if refresh, ok := c.refresh.get(); ok {
			w.file = refresh.reveal()
		}
		return saved{}, upTo(r, 50*time.Millisecond), w
	case wait:
		if chance(r, b.stops) {
			return stopRequested{}, upTo(r, c.duration), w
		}
		return waitEnded{}, c.duration, w
	}
	panic(fmt.Sprintf("answer: no answer for %T", cmd))
}

var epoch = time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)

// generate makes one run, until the core stops or maxSteps.
func generate(r *rand.Rand) genRun {
	b := randomBias(r)
	w := world{file: tokenPool[0], now: epoch}
	s, cmd := start()
	g := genRun{first: cmd}
	for range maxSteps {
		if _, done := cmd.(stop); done {
			break
		}
		e, took, w2 := answer(r, b, w, cmd)
		w = w2
		w.now = w.now.Add(took)
		t := step(s, e, w.now)
		g.records = append(g.records, record{answered: cmd, event: e, at: w.now, before: s, result: t})
		s, cmd = t.next, t.do
	}
	return g
}

// forEachRun generates runsPerTest runs and checks each with check, which returns its first
// violation. It returns the runs, for counting cases.
func forEachRun(t *testing.T, check func(genRun) error) []genRun {
	t.Helper()
	r := newRand(t)
	runs := make([]genRun, runsPerTest)
	for i := range runs {
		runs[i] = generate(r)
		if err := check(runs[i]); err != nil {
			t.Fatalf("run %d: %v\n%s", i, err, describeRun(runs[i]))
		}
	}
	return runs
}

// Descriptions, for comparing commands and for failure messages. Tests may reveal the tokens:
// they are made up.

func describeCommand(c command) string {
	switch c := c.(type) {
	case readRefreshToken:
		return "read the refresh token"
	case postRefresh:
		return "refresh with " + c.token.reveal()
	case saveTokens:
		return fmt.Sprintf("save %s and %s", describeOptionalToken(c.refresh), c.access.reveal())
	case wait:
		return fmt.Sprintf("wait %v", c.duration)
	case stop:
		return "stop"
	}
	panic(fmt.Sprintf("describeCommand: %T", c))
}

func describeOptionalToken(o option[refreshToken]) string {
	if t, ok := o.get(); ok {
		return t.reveal()
	}
	return "no refresh token"
}

func describeEvent(e event) string {
	switch e := e.(type) {
	case tokenRead:
		return "read " + e.token.reveal()
	case tokenUnreadable:
		return "unreadable: " + e.reason
	case granted:
		return fmt.Sprintf("granted %s and %s for %v", describeOptionalToken(e.refresh), e.access.reveal(), e.lifetime)
	case rejected:
		return "rejected: " + e.code
	case refreshFailed:
		return "refresh failed: " + e.reason
	case saved:
		return "saved"
	case saveFailed:
		return "save failed: " + e.reason
	case waitEnded:
		return "wait ended"
	case stopRequested:
		return "stop requested"
	}
	panic(fmt.Sprintf("describeEvent: %T", e))
}

func describeLogs(lines []logLine) string {
	var b strings.Builder
	for _, l := range lines {
		fmt.Fprintf(&b, "[%v %q", l.level, l.msg)
		for _, a := range l.attrs {
			fmt.Fprintf(&b, " %s=%s", a.Key, a.Value)
		}
		b.WriteString("]")
	}
	return b.String()
}

func describeRun(g genRun) string {
	var b strings.Builder
	fmt.Fprintf(&b, "start: %s\n", describeCommand(g.first))
	for i, rec := range g.records {
		fmt.Fprintf(&b, "%3d +%v %s -> %T, %s %s\n", i, rec.at.Sub(epoch), describeEvent(rec.event),
			rec.result.next.phase, describeCommand(rec.result.do), describeLogs(rec.result.log))
	}
	return b.String()
}

// The properties. Each returns the first step that breaks it.

// A refresh token the provider rejected is not presented again until a different token is read.
func rejectedTokenNotPresentedAgain(g genRun) error {
	blocked := map[string]bool{}
	for i, rec := range g.records {
		switch e := rec.event.(type) {
		case rejected:
			blocked[rec.answered.(postRefresh).token.reveal()] = true
		case tokenRead:
			blocked = map[string]bool{e.token.reveal(): blocked[e.token.reveal()]}
		}
		if p, ok := rec.result.do.(postRefresh); ok && blocked[p.token.reveal()] {
			return fmt.Errorf("step %d presents %s again after it was rejected", i, p.token.reveal())
		}
	}
	return nil
}

// Between a grant and its save, nothing reads the token file or refreshes.
func noRefreshWhileUnsaved(g genRun) error {
	unsavedGrant := false
	for i, rec := range g.records {
		switch rec.event.(type) {
		case granted:
			unsavedGrant = true
		case saved:
			unsavedGrant = false
		}
		switch rec.result.do.(type) {
		case readRefreshToken, postRefresh:
			if unsavedGrant {
				return fmt.Errorf("step %d: %s while tokens are unsaved", i, describeCommand(rec.result.do))
			}
		}
	}
	return nil
}

// Each save carries the latest grant's access token together with its refresh token, so the
// refresh token is written before, or in the same save as, the access token is published. A grant
// is saved at once, and a stop with tokens unsaved says so; nothing else drops them.
func savesCarryTheLatestGrant(g genRun) error {
	var latest option[granted]
	for i, rec := range g.records {
		if e, ok := rec.event.(granted); ok {
			latest = some(e)
			if _, ok := rec.result.do.(saveTokens); !ok {
				return fmt.Errorf("step %d: a grant is followed by %s, not a save", i, describeCommand(rec.result.do))
			}
		}
		if _, ok := rec.event.(saved); ok {
			latest = none[granted]()
		}
		grant, unsavedGrant := latest.get()
		if c, ok := rec.result.do.(saveTokens); ok {
			want := saveTokens{refresh: grant.refresh, access: grant.access}
			if !unsavedGrant || describeCommand(c) != describeCommand(want) {
				return fmt.Errorf("step %d: %s, but the unsaved grant is %v", i, describeCommand(c), describeEvent(grant))
			}
		}
		lostLine := strings.Contains(describeLogs(rec.result.log), "couldn't be saved")
		if _, stopping := rec.result.do.(stop); stopping && unsavedGrant != lostLine {
			return fmt.Errorf("step %d stops with unsaved tokens %v, logging %s", i, unsavedGrant, describeLogs(rec.result.log))
		}
	}
	return nil
}

// After a failure the wait is retryMin doubled for each failure since the last save, up to
// retryMax. After a save it is what remains of 80% of the lifetime. Otherwise it is recheck.
func waitsAreBounded(g genRun) error {
	failures := 0
	var grantedAt time.Time
	var lifetime time.Duration
	for i, rec := range g.records {
		w, isWait := rec.result.do.(wait)
		var want time.Duration
		switch e := rec.event.(type) {
		case granted:
			grantedAt, lifetime = rec.at, e.lifetime
			continue
		case refreshFailed, saveFailed:
			want = min(retryMin<<min(failures, 20), retryMax)
			failures++
			if isWait && (w.duration < retryMin || w.duration > retryMax) {
				return fmt.Errorf("step %d waits %v after a failure", i, w.duration)
			}
		case saved:
			want = max(grantedAt.Add(lifetime*4/5).Sub(rec.at), 0)
			failures = 0
		case tokenRead, tokenUnreadable, rejected:
			want = recheck
		default:
			continue
		}
		if !isWait {
			continue // a read token that is presented
		}
		if w.duration != want {
			return fmt.Errorf("step %d waits %v after %s, want %v", i, w.duration, describeEvent(rec.event), want)
		}
	}
	return nil
}

// A stop request always stops.
func stopRequestsStop(g genRun) error {
	for i, rec := range g.records {
		if _, ok := rec.event.(stopRequested); !ok {
			continue
		}
		_, stops := rec.result.do.(stop)
		_, stopped := rec.result.next.phase.(stopped)
		if !stops || !stopped {
			return fmt.Errorf("step %d: a stop request leads to %s", i, describeCommand(rec.result.do))
		}
	}
	return nil
}

// No log line contains a token, through either of slog's handlers.
func logsHaveNoTokens(g genRun) error {
	var tokens []string
	for _, rec := range g.records {
		switch e := rec.event.(type) {
		case tokenRead:
			tokens = append(tokens, e.token.reveal())
		case granted:
			tokens = append(tokens, e.access.reveal())
			if refresh, ok := e.refresh.get(); ok {
				tokens = append(tokens, refresh.reveal())
			}
		}
	}
	var out bytes.Buffer
	text, json := slog.New(slog.NewTextHandler(&out, nil)), slog.New(slog.NewJSONHandler(&out, nil))
	for _, rec := range g.records {
		for _, l := range rec.result.log {
			text.LogAttrs(context.Background(), l.level, l.msg, l.attrs...)
			json.LogAttrs(context.Background(), l.level, l.msg, l.attrs...)
		}
	}
	for _, tok := range tokens {
		if strings.Contains(out.String(), tok) {
			return fmt.Errorf("the logs contain %s:\n%s", tok, out.String())
		}
	}
	return nil
}

func allOf(checks ...func(genRun) error) func(genRun) error {
	return func(g genRun) error {
		for _, check := range checks {
			if err := check(g); err != nil {
				return err
			}
		}
		return nil
	}
}

// cases are the situations the generated runs must reach, each with a test of whether a run did.
var cases = []struct {
	name    string
	reached func(genRun) bool
}{
	{"skipped the rejected token", anyStep(func(rec record) bool {
		_, read := rec.event.(tokenRead)
		_, waits := rec.result.do.(wait)
		return read && waits
	})},
	{"presented a new token after a rejection", func(g genRun) bool {
		rejectedOne := false
		for _, rec := range g.records {
			_, isRejected := rec.event.(rejected)
			_, presents := rec.result.do.(postRefresh)
			if rejectedOne && presents {
				return true
			}
			rejectedOne = rejectedOne || isRejected
		}
		return false
	}},
	{"backed off to retryMax", anyStep(func(rec record) bool {
		return rec.result.do == command(wait{retryMax}) && rec.result.next.retry == retryMax && isFailure(rec.event)
	})},
	{"saved after a failed save", func(g genRun) bool {
		failedSave := false
		for _, rec := range g.records {
			switch rec.event.(type) {
			case saveFailed:
				failedSave = true
			case saved:
				if failedSave {
					return true
				}
			case granted:
				failedSave = false
			}
		}
		return false
	}},
	{"stopped with tokens unsaved", anyStep(func(rec record) bool {
		_, ok := rec.before.phase.(waitingToSave)
		return ok && rec.result.do == command(stop{})
	})},
	{"stopped with nothing unsaved", anyStep(func(rec record) bool {
		_, ok := rec.before.phase.(waitingToRead)
		return ok && rec.result.do == command(stop{})
	})},
	{"granted with a new refresh token", anyStep(func(rec record) bool {
		g, ok := rec.event.(granted)
		return ok && g.refresh.ok
	})},
	{"granted without one", anyStep(func(rec record) bool {
		g, ok := rec.event.(granted)
		return ok && !g.refresh.ok
	})},
	{"refresh due at once after a save", anyStep(func(rec record) bool {
		_, ok := rec.event.(saved)
		return ok && rec.result.do == command(wait{0})
	})},
	{"refresh token file unreadable", anyStep(func(rec record) bool { _, ok := rec.event.(tokenUnreadable); return ok })},
	{"refresh failed", anyStep(func(rec record) bool { _, ok := rec.event.(refreshFailed); return ok })},
}

func anyStep(p func(record) bool) func(genRun) bool {
	return func(g genRun) bool {
		for _, rec := range g.records {
			if p(rec) {
				return true
			}
		}
		return false
	}
}

func isFailure(e event) bool {
	switch e.(type) {
	case refreshFailed, saveFailed:
		return true
	}
	return false
}

// minCaseShare is the least share of runs that must reach each case. Each run reaches a case or
// doesn't independently of the others, and every case is reached by over a fifth of runs (see
// TestStepProperties's log). With 2000 runs that is a mean of over 400, so by a Chernoff bound
// the chance that a case falls under 10% (200 runs) by bad luck is below exp(-400*0.5²/2) ≈ 2e-22.
const minCaseShare = 0.10

func TestStepProperties(t *testing.T) {
	runs := forEachRun(t, allOf(
		rejectedTokenNotPresentedAgain,
		noRefreshWhileUnsaved,
		savesCarryTheLatestGrant,
		waitsAreBounded,
		stopRequestsStop,
		logsHaveNoTokens,
	))
	for _, c := range cases {
		n := 0
		for _, g := range runs {
			if c.reached(g) {
				n++
			}
		}
		share := float64(n) / float64(len(runs))
		t.Logf("%-42s %5.1f%% of runs", c.name, 100*share)
		if share < minCaseShare {
			t.Errorf("only %.1f%% of runs reached %q; the generator isn't exploring it", 100*share, c.name)
		}
	}
}

// reference is the loop that the core replaced, as reviewed, with each effect replaced by do,
// which is given the command and the lines logged since the last one, and returns what happened.
// It is a second, imperative statement of the same behaviour.
func reference(do func(command, []logLine) (event, time.Time)) {
	retry := retryMin
	rejectedText := ""        // the refresh token the provider last rejected
	var unsavedGrant *granted // a refresh's tokens until they are saved
	var grantedAt time.Time
	var lines []logLine
	issue := func(c command) (event, time.Time) {
		e, at := do(c, lines)
		lines = nil
		return e, at
	}
	say := func(level slog.Level, msg string, attrs ...slog.Attr) {
		lines = append(lines, logLine{level, msg, attrs})
	}
	for {
		pause := recheck
		if unsavedGrant == nil {
			e, _ := issue(readRefreshToken{})
			switch e := e.(type) {
			case tokenUnreadable:
				say(slog.LevelError, "can't read the refresh token", slog.String("err", e.reason))
			case tokenRead:
				if e.token.reveal() == rejectedText {
					break // waiting for a new sign-in
				}
				r, at := issue(postRefresh{e.token})
				switch r := r.(type) {
				case rejected:
					rejectedText = e.token.reveal()
					say(slog.LevelError, "sign in again: the provider rejected the refresh token",
						slog.String("error", r.code), slog.String("description", r.description))
				case refreshFailed:
					pause, retry = retry, min(retry*2, retryMax)
					say(slog.LevelWarn, "refresh failed; retrying", slog.String("err", r.reason), slog.Duration("in", pause))
				case granted:
					unsavedGrant, grantedAt = &r, at
				}
			}
		}
		if unsavedGrant != nil {
			e, at := issue(saveTokens{refresh: unsavedGrant.refresh, access: unsavedGrant.access})
			switch e := e.(type) {
			case saveFailed:
				pause, retry = retry, min(retry*2, retryMax)
				say(slog.LevelError, "can't save the new tokens; retrying", slog.String("err", e.reason), slog.Duration("in", pause))
			case saved:
				pause = max(time.Duration(0), grantedAt.Add(unsavedGrant.lifetime*4/5).Sub(at))
				say(slog.LevelInfo, "refreshed", slog.Duration("access_token_lifetime", unsavedGrant.lifetime),
					slog.Duration("next_refresh_in", pause.Round(time.Second)))
				unsavedGrant, rejectedText, retry = nil, "", retryMin
			}
		}
		if e, _ := issue(wait{pause}); e == event(stopRequested{}) {
			if unsavedGrant != nil {
				say(slog.LevelError, "stopping with a new refresh token that couldn't be saved; sign in again")
			}
			issue(stop{})
			return
		}
	}
}

var errEndOfRun = errors.New("end of the generated run")

// matchesReference replays a run's events through reference and checks that it issues the same
// commands, and logs the same lines, as the core did.
func matchesReference(g genRun) (err error) {
	defer func() {
		if r := recover(); r != nil && r != errEndOfRun {
			panic(r)
		}
	}()
	i := 0 // the reference's ith command answers the ith record
	reference(func(c command, lines []logLine) (event, time.Time) {
		wantCmd, wantLines := g.first, []logLine(nil)
		if i > 0 {
			wantCmd, wantLines = g.records[i-1].result.do, g.records[i-1].result.log
		}
		if got, want := describeCommand(c), describeCommand(wantCmd); got != want {
			err = fmt.Errorf("step %d: the reference does %q, the core %q", i, got, want)
			panic(errEndOfRun)
		}
		if got, want := describeLogs(lines), describeLogs(wantLines); got != want {
			err = fmt.Errorf("step %d: the reference logs %s, the core %s", i, got, want)
			panic(errEndOfRun)
		}
		if i == len(g.records) {
			panic(errEndOfRun) // the core stopped, or the run reached maxSteps
		}
		rec := g.records[i]
		i++
		return rec.event, rec.at
	})
	if i != len(g.records) {
		return fmt.Errorf("the reference stopped after %d steps, the core after %d", i, len(g.records))
	}
	return err
}

func TestStepMatchesReference(t *testing.T) {
	forEachRun(t, matchesReference)
}

// Every phase, given every event: the events its command can produce are accepted, and anything
// else panics, because it would be a bug in the shell.
func TestStepAcceptsOnlyPossibleEvents(t *testing.T) {
	tok := newRefreshToken("refresh-token-a")
	tokens := unsaved{refresh: some(tok), access: newAccessToken("access-token-1"), lifetime: time.Hour, refreshAt: epoch}
	phases := []phase{reading{}, refreshing{tok}, saving{tokens}, waitingToRead{}, waitingToSave{tokens}, stopped{}}
	events := []event{
		tokenRead{tok}, tokenUnreadable{"x"},
		granted{access: tokens.access, lifetime: time.Hour}, rejected{"invalid_grant", ""}, refreshFailed{"x"},
		saved{}, saveFailed{"x"},
		waitEnded{}, stopRequested{},
	}
	possible := map[string][]string{
		"main.reading":       {"main.tokenRead", "main.tokenUnreadable"},
		"main.refreshing":    {"main.granted", "main.rejected", "main.refreshFailed"},
		"main.saving":        {"main.saved", "main.saveFailed"},
		"main.waitingToRead": {"main.waitEnded", "main.stopRequested"},
		"main.waitingToSave": {"main.waitEnded", "main.stopRequested"},
		"main.stopped":       {},
	}
	for _, p := range phases {
		for _, e := range events {
			want := false
			for _, name := range possible[fmt.Sprintf("%T", p)] {
				want = want || name == fmt.Sprintf("%T", e)
			}
			if got := accepts(p, e); got != want {
				t.Errorf("phase %T, event %T: accepted %v, want %v", p, e, got, want)
			}
		}
	}
}

// accepts reports whether step takes e in phase p without panicking.
func accepts(p phase, e event) (ok bool) {
	defer func() { ok = recover() == nil }()
	step(state{phase: p, retry: retryMin}, e, epoch)
	return
}
