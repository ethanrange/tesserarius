// Package core decides everything tesserarius does. It is a pure state machine: Step takes the
// state, an event and the time, and returns the next state, lines to log, and one command for the
// shell to run. It does no IO and reads no clock.
//
// Given truthful events, it guarantees:
//   - It never refreshes while tokens are unsaved, so a new refresh token is never dropped; the
//     save is retried instead.
//   - Each save carries the new refresh token with the access token; the shell writes it first.
//   - A rejected refresh token isn't presented again until new tokens are saved or another token
//     is rejected. Meanwhile the file is reread every Recheck, for a new sign-in.
//   - Failures back off from RetryMin to RetryMax. After a save, the next refresh is due at the
//     refresh percentage (80% by default) of the access token's lifetime, counted from the grant.
package core

import (
	"fmt"
	"log/slog"
	"time"
)

const (
	RetryMin        = 5 * time.Second
	RetryMax        = 5 * time.Minute
	Recheck         = 10 * time.Second // how often to look for a new sign-in after a rejection
	DefaultLifetime = 5 * time.Minute  // when the provider doesn't say how long access tokens last
)

// RefreshPercent is when to refresh, as a percentage of the access token's lifetime: 1 to 99.
type RefreshPercent struct{ p int }

func NewRefreshPercent(p int) (RefreshPercent, error) {
	if p < 1 || p > 99 {
		return RefreshPercent{}, fmt.Errorf("the refresh percentage must be from 1 to 99, not %d", p)
	}
	return RefreshPercent{p}, nil
}

// of is p% of d, rounded down. It is d*p/100, split so that it can't overflow for any Duration.
func (r RefreshPercent) of(d time.Duration) time.Duration {
	p := time.Duration(r.p)
	return d/100*p + d%100*p/100
}

// State is what the core remembers between steps.
type State struct {
	refreshAt    RefreshPercent
	phase        phase
	retry        time.Duration // the wait after the next failure
	lastRejected *RefreshToken // nil, or the token last rejected, until new tokens are saved
}

// phase is which command's result the core is waiting for.
type phase interface{ isPhase() }

type (
	reading       struct{}
	refreshing    struct{ token RefreshToken }
	saving        struct{ tokens unsaved }
	waitingToRead struct{}
	waitingToSave struct{ tokens unsaved }
	stopped       struct{}
)

func (reading) isPhase()       {}
func (refreshing) isPhase()    {}
func (saving) isPhase()        {}
func (waitingToRead) isPhase() {}
func (waitingToSave) isPhase() {}
func (stopped) isPhase()       {}

// unsaved is a grant until it is saved. Its refresh token may be the only copy.
type unsaved struct {
	Granted
	refreshAt time.Time
}

// Event is what happened when the shell ran a command.
type Event interface{ isEvent() }

type (
	TokenRead       struct{ Token RefreshToken } // answers ReadRefreshToken
	TokenUnreadable struct{ Reason string }      // answers ReadRefreshToken
	Saved           struct{}                     // answers SaveTokens
	SaveFailed      struct{ Reason string }      // answers SaveTokens
	WaitEnded       struct{}                     // answers Wait
	StopRequested   struct{}                     // answers Wait, cut short by a stop signal
)

// Reply answers PostRefresh. See ParseReply.
type Reply interface {
	Event
	isReply()
}

type (
	Granted struct {
		Access   AccessToken
		Refresh  *RefreshToken // nil if the provider kept the old one
		Lifetime time.Duration // always positive
	}
	Rejected      struct{ Code, Description string } // the provider refused the refresh token
	RefreshFailed struct{ Reason string }            // anything else; worth retrying
)

func (TokenRead) isEvent()       {}
func (TokenUnreadable) isEvent() {}
func (Saved) isEvent()           {}
func (SaveFailed) isEvent()      {}
func (WaitEnded) isEvent()       {}
func (StopRequested) isEvent()   {}
func (Granted) isEvent()         {}
func (Rejected) isEvent()        {}
func (RefreshFailed) isEvent()   {}
func (Granted) isReply()         {}
func (Rejected) isReply()        {}
func (RefreshFailed) isReply()   {}

// Command is an effect for the shell to run.
type Command interface{ isCommand() }

type (
	ReadRefreshToken struct{}
	PostRefresh      struct{ Token RefreshToken }
	SaveTokens       struct { // the refresh token, if any, first
		Refresh *RefreshToken // nil if there is no new one
		Access  AccessToken
	}
	Wait struct{ Duration time.Duration }
	Stop struct{}
)

func (ReadRefreshToken) isCommand() {}
func (PostRefresh) isCommand()      {}
func (SaveTokens) isCommand()       {}
func (Wait) isCommand()             {}
func (Stop) isCommand()             {}

type LogLine struct {
	Level slog.Level
	Msg   string
	Attrs []slog.Attr
}

// Transition is the result of a step.
type Transition struct {
	Next State
	Log  []LogLine
	Do   Command
}

// Start reads the token and refreshes at once. Each later refresh is due at refreshAt.
func Start(refreshAt RefreshPercent) (State, Command) {
	return State{refreshAt: refreshAt, phase: reading{}, retry: RetryMin}, ReadRefreshToken{}
}

// Step is the whole of tesserarius's logic. now is when e happened.
func Step(s State, e Event, now time.Time) Transition {
	assert(s.retry >= RetryMin && s.retry <= RetryMax, "retry out of range")
	assert(s.refreshAt.p >= 1 && s.refreshAt.p <= 99, "refresh percentage out of range")
	switch p := s.phase.(type) {
	case reading:
		switch e := e.(type) {
		case TokenRead:
			if s.lastRejected != nil && s.lastRejected.Reveal() == e.Token.Reveal() {
				return Transition{Next: s.in(waitingToRead{}), Do: Wait{Recheck}} // wait for a new sign-in
			}
			return Transition{Next: s.in(refreshing{e.Token}), Do: PostRefresh{e.Token}}
		case TokenUnreadable:
			return Transition{Next: s.in(waitingToRead{}), Do: Wait{Recheck},
				Log: logs(slog.LevelError, "can't read the refresh token", slog.String("err", e.Reason))}
		}
	case refreshing:
		switch e := e.(type) {
		case Granted:
			assert(e.Lifetime > 0, "lifetime isn't positive")
			tokens := unsaved{e, now.Add(s.refreshAt.of(e.Lifetime))}
			return Transition{Next: s.in(saving{tokens}), Do: tokens.save()}
		case Rejected:
			return Transition{
				Next: State{refreshAt: s.refreshAt, phase: waitingToRead{}, retry: s.retry, lastRejected: &p.token},
				Log: logs(slog.LevelError, "sign in again: the provider rejected the refresh token",
					slog.String("error", e.Code), slog.String("description", e.Description)),
				Do: Wait{Recheck},
			}
		case RefreshFailed:
			return Transition{Next: s.failed(waitingToRead{}), Do: Wait{s.retry},
				Log: logs(slog.LevelWarn, "refresh failed; retrying", slog.String("err", e.Reason), slog.Duration("in", s.retry))}
		}
	case saving:
		switch e := e.(type) {
		case Saved:
			untilRefresh := max(p.tokens.refreshAt.Sub(now), 0) // zero if saving took that long
			return Transition{
				Next: State{refreshAt: s.refreshAt, phase: waitingToRead{}, retry: RetryMin},
				Log: logs(slog.LevelInfo, "refreshed", slog.Duration("access_token_lifetime", p.tokens.Lifetime),
					slog.Duration("next_refresh_in", untilRefresh.Round(time.Second))),
				Do: Wait{untilRefresh},
			}
		case SaveFailed:
			// Keep the tokens and retry the save: refreshing instead would lose the new refresh token.
			return Transition{Next: s.failed(waitingToSave{p.tokens}), Do: Wait{s.retry},
				Log: logs(slog.LevelError, "can't save the new tokens; retrying", slog.String("err", e.Reason), slog.Duration("in", s.retry))}
		}
	case waitingToRead:
		switch e.(type) {
		case WaitEnded:
			return Transition{Next: s.in(reading{}), Do: ReadRefreshToken{}}
		case StopRequested:
			return Transition{Next: s.in(stopped{}), Do: Stop{}}
		}
	case waitingToSave:
		switch e.(type) {
		case WaitEnded:
			return Transition{Next: s.in(saving{p.tokens}), Do: p.tokens.save()}
		case StopRequested:
			return Transition{Next: s.in(stopped{}), Do: Stop{},
				Log: logs(slog.LevelError, "stopping with a new refresh token that couldn't be saved; sign in again")}
		}
	case stopped:
	default:
		panic(fmt.Sprintf("Step: unknown phase %T", s.phase))
	}
	// The shell answers each command only with the events listed beside it. Print only the types:
	// the values may hold tokens.
	panic(fmt.Sprintf("Step: event %T can't happen in phase %T", e, s.phase))
}

func (s State) in(p phase) State {
	return State{refreshAt: s.refreshAt, phase: p, retry: s.retry, lastRejected: s.lastRejected}
}

// failed doubles the next failure's wait.
func (s State) failed(p phase) State {
	return State{refreshAt: s.refreshAt, phase: p, retry: min(s.retry*2, RetryMax), lastRejected: s.lastRejected}
}

func (u unsaved) save() Command { return SaveTokens{Refresh: u.Refresh, Access: u.Access} }

func logs(level slog.Level, msg string, attrs ...slog.Attr) []LogLine {
	return []LogLine{{Level: level, Msg: msg, Attrs: attrs}}
}

func assert(ok bool, invariant string) {
	if !ok {
		panic("invariant violated: " + invariant)
	}
}
