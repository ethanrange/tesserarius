package core

import (
	"fmt"
	"log/slog"
	"time"
)

const (
	RetryMin        = 5 * time.Second
	RetryMax        = 5 * time.Minute
	Recheck         = 10 * time.Second // after a rejection, to look for a new sign-in
	DefaultLifetime = 5 * time.Minute  // when expires_in is missing or unusable
)

type RefreshFraction struct{ f float64 }

func NewRefreshFraction(f float64) (RefreshFraction, error) {
	if !(f > 0 && f <= 1) {
		return RefreshFraction{}, fmt.Errorf("the refresh fraction must be above 0 and at most 1, not %v", f)
	}
	return RefreshFraction{f}, nil
}

// At most d: float64(d) can round up, even to 2^63, which a Duration can't hold.
func (r RefreshFraction) of(d time.Duration) time.Duration {
	if x := float64(d) * r.f; x < float64(d) {
		return time.Duration(x)
	}
	return d
}

type State struct {
	refreshAt    RefreshFraction
	lifetime     time.Duration // overrides expires_in, unless zero
	phase        phase
	retry        time.Duration // the wait after the next failure
	lastRejected *RefreshToken // cleared when new tokens are saved
}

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

type unsaved struct {
	Granted
	refreshAt time.Time
}

type Event interface{ isEvent() }

type ReadOutcome interface {
	Event
	isReadOutcome()
}

type (
	TokenRead       struct{ Token RefreshToken }
	TokenUnreadable struct{ Reason string }
)

func (TokenRead) isEvent()             {}
func (TokenUnreadable) isEvent()       {}
func (TokenRead) isReadOutcome()       {}
func (TokenUnreadable) isReadOutcome() {}

type RefreshOutcome interface {
	Event
	isRefreshOutcome()
}

type (
	Granted struct {
		Access   AccessToken
		Refresh  *RefreshToken // nil if the provider kept the old one
		Lifetime time.Duration
	}
	Rejected      struct{ Code, Description string }
	RefreshFailed struct{ Reason string }
)

func (Granted) isEvent()                {}
func (Rejected) isEvent()               {}
func (RefreshFailed) isEvent()          {}
func (Granted) isRefreshOutcome()       {}
func (Rejected) isRefreshOutcome()      {}
func (RefreshFailed) isRefreshOutcome() {}

type SaveOutcome interface {
	Event
	isSaveOutcome()
}

type (
	Saved      struct{}
	SaveFailed struct{ Reason string }
)

func (Saved) isEvent()            {}
func (SaveFailed) isEvent()       {}
func (Saved) isSaveOutcome()      {}
func (SaveFailed) isSaveOutcome() {}

type WaitOutcome interface {
	Event
	isWaitOutcome()
}

type (
	WaitEnded     struct{}
	StopRequested struct{} // a stop signal cut the wait short
)

func (WaitEnded) isEvent()           {}
func (StopRequested) isEvent()       {}
func (WaitEnded) isWaitOutcome()     {}
func (StopRequested) isWaitOutcome() {}

type Command interface{ isCommand() }

type (
	ReadRefreshToken struct{}
	PostRefresh      struct{ Token RefreshToken }
	SaveTokens       struct {
		Refresh *RefreshToken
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

type Transition struct {
	Next State
	Log  []LogLine
	Do   Command
}

func Start(refreshAt RefreshFraction, lifetime time.Duration) (State, Command) {
	return State{refreshAt: refreshAt, lifetime: lifetime, phase: reading{}, retry: RetryMin}, ReadRefreshToken{}
}

// now is when e happened.
func Step(s State, e Event, now time.Time) Transition {
	assert(s.retry >= RetryMin && s.retry <= RetryMax, "retry out of range")
	assert(s.refreshAt.f > 0 && s.refreshAt.f <= 1, "refresh fraction out of range")
	assert(s.lifetime >= 0, "negative lifetime")
	switch p := s.phase.(type) {
	case reading:
		switch e := e.(type) {
		case TokenRead:
			if s.lastRejected != nil && s.lastRejected.Reveal() == e.Token.Reveal() {
				return Transition{Next: s.in(waitingToRead{}), Do: Wait{Recheck}}
			}
			return Transition{Next: s.in(refreshing{e.Token}), Do: PostRefresh{e.Token}}
		case TokenUnreadable:
			return Transition{Next: s.in(waitingToRead{}), Do: Wait{Recheck},
				Log: logs(slog.LevelError, "failed to read the refresh token", slog.String("err", e.Reason))}
		}
	case refreshing:
		switch e := e.(type) {
		case Granted:
			if s.lifetime > 0 {
				e.Lifetime = s.lifetime
			}
			assert(e.Lifetime > 0, "lifetime isn't positive")
			tokens := unsaved{e, now.Add(s.refreshAt.of(e.Lifetime))}
			return Transition{Next: s.in(saving{tokens}), Do: tokens.save()}
		case Rejected:
			return Transition{
				Next: State{refreshAt: s.refreshAt, lifetime: s.lifetime, phase: waitingToRead{}, retry: s.retry, lastRejected: &p.token},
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
			untilRefresh := max(p.tokens.refreshAt.Sub(now), 0)
			return Transition{
				Next: State{refreshAt: s.refreshAt, lifetime: s.lifetime, phase: waitingToRead{}, retry: RetryMin},
				Log: logs(slog.LevelInfo, "refreshed", slog.Duration("access_token_lifetime", p.tokens.Lifetime),
					slog.Duration("next_refresh_in", untilRefresh.Round(time.Second))),
				Do: Wait{untilRefresh},
			}
		case SaveFailed:
			// Retry the save: refreshing again would lose the new refresh token.
			return Transition{Next: s.failed(waitingToSave{p.tokens}), Do: Wait{s.retry},
				Log: logs(slog.LevelError, "failed to save the new tokens; retrying", slog.String("err", e.Reason), slog.Duration("in", s.retry))}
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
				Log: logs(slog.LevelError, "stopping with a new refresh token that could not be saved; sign in again")}
		}
	case stopped:
	default:
		panic(fmt.Sprintf("Step: unknown phase %T", s.phase))
	}
	// Only the types: the values may hold tokens.
	panic(fmt.Sprintf("Step: event %T cannot happen in phase %T", e, s.phase))
}

func (s State) in(p phase) State {
	return State{refreshAt: s.refreshAt, lifetime: s.lifetime, phase: p, retry: s.retry, lastRejected: s.lastRejected}
}

func (s State) failed(p phase) State {
	return State{refreshAt: s.refreshAt, lifetime: s.lifetime, phase: p, retry: min(s.retry*2, RetryMax), lastRejected: s.lastRejected}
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
