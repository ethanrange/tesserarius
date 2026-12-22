//go:build linux || darwin

package main

// The functional core: a state machine with no IO, clock or globals. The shell (shell.go) runs
// each command it returns and feeds back what happened as an event.
//
// What it guarantees, given that the shell answers each command truthfully:
//   - It asks to refresh only when no tokens are waiting to be saved, so a new refresh token is
//     never dropped. While unsaved, the tokens are carried in the state and the save is retried.
//   - Each save carries the new refresh token with the access token; the shell writes it first.
//   - A refresh token the provider rejected is not presented again until new tokens are saved or
//     another token is rejected. Meanwhile the file is reread every recheck, for a new sign-in.
//   - Failures back off from retryMin to retryMax. After a save, the next refresh is due at 80%
//     of the access token's lifetime, counted from when the provider granted it.

import (
	"fmt"
	"log/slog"
	"time"
)

const (
	retryMin        = 5 * time.Second
	retryMax        = 5 * time.Minute
	recheck         = 10 * time.Second // how often to look for a new sign-in after a rejection
	defaultLifetime = 5 * time.Minute  // when the provider doesn't say how long access tokens last
)

// state is everything the core remembers between steps.
type state struct {
	phase        phase
	retry        time.Duration        // the wait after the next failure
	lastRejected option[refreshToken] // the token the provider last rejected, until a refresh succeeds
}

// phase says which command's result the core is waiting for.
type phase interface{ isPhase() }

type (
	reading       struct{}                     // the refresh token file
	refreshing    struct{ token refreshToken } // the provider's reply to this token
	saving        struct{ tokens unsaved }     // the files to be written
	waitingToRead struct{}                     // a wait, after which it reads the file again
	waitingToSave struct{ tokens unsaved }     // a wait, after which it retries the save
	stopped       struct{}                     // nothing: the shell has stopped
)

func (reading) isPhase()       {}
func (refreshing) isPhase()    {}
func (saving) isPhase()        {}
func (waitingToRead) isPhase() {}
func (waitingToSave) isPhase() {}
func (stopped) isPhase()       {}

// unsaved is what a refresh returned, until it is saved. Its refresh token may be the only copy.
type unsaved struct {
	refresh   option[refreshToken] // none if the provider kept the old one
	access    accessToken
	lifetime  time.Duration
	refreshAt time.Time // 80% of the lifetime after the provider granted it
}

// event is what happened when the shell ran a command.
type event interface{ isEvent() }

type (
	tokenRead       struct{ token refreshToken } // answers readRefreshToken
	tokenUnreadable struct{ reason string }      // answers readRefreshToken
	saved           struct{}                     // answers saveTokens
	saveFailed      struct{ reason string }      // answers saveTokens
	waitEnded       struct{}                     // answers wait
	stopRequested   struct{}                     // answers wait: a stop signal cut it short
)

// reply is the token endpoint's answer to postRefresh. See parseReply.
type reply interface {
	event
	isReply()
}

type (
	// granted is a successful refresh.
	granted struct {
		access   accessToken
		refresh  option[refreshToken] // none if the provider kept the old one
		lifetime time.Duration        // always positive
	}
	// rejected is the provider refusing the refresh token, e.g. invalid_grant.
	rejected struct{ code, description string }
	// refreshFailed is anything else: the network, a 5xx, a 429, a reply that makes no sense.
	refreshFailed struct{ reason string }
)

func (tokenRead) isEvent()       {}
func (tokenUnreadable) isEvent() {}
func (saved) isEvent()           {}
func (saveFailed) isEvent()      {}
func (waitEnded) isEvent()       {}
func (stopRequested) isEvent()   {}
func (granted) isEvent()         {}
func (rejected) isEvent()        {}
func (refreshFailed) isEvent()   {}
func (granted) isReply()         {}
func (rejected) isReply()        {}
func (refreshFailed) isReply()   {}

// command is an effect for the shell to run.
type command interface{ isCommand() }

type (
	readRefreshToken struct{}
	postRefresh      struct{ token refreshToken }
	// saveTokens writes the refresh token, if there is one, and only then the access token.
	saveTokens struct {
		refresh option[refreshToken]
		access  accessToken
	}
	wait struct{ duration time.Duration }
	stop struct{}
)

func (readRefreshToken) isCommand() {}
func (postRefresh) isCommand()      {}
func (saveTokens) isCommand()       {}
func (wait) isCommand()             {}
func (stop) isCommand()             {}

// logLine is a message for the shell to log.
type logLine struct {
	level slog.Level
	msg   string
	attrs []slog.Attr
}

// transition is the result of a step: the next state, what to log, and what to do next.
type transition struct {
	next state
	log  []logLine
	do   command
}

// start is the state and command the core begins with: read the token and refresh at once.
func start() (state, command) {
	return state{phase: reading{}, retry: retryMin}, readRefreshToken{}
}

// step is the whole of tesserarius's logic. now is when the event happened.
func step(s state, e event, now time.Time) transition {
	assert(s.retry >= retryMin && s.retry <= retryMax, "retry out of range")
	switch p := s.phase.(type) {
	case reading:
		switch e := e.(type) {
		case tokenRead:
			if s.lastRejected.holds(e.token.sameAs) {
				// Still the token the provider rejected: wait for a new sign-in.
				return transition{next: s.in(waitingToRead{}), do: wait{recheck}}
			}
			return transition{next: s.in(refreshing{e.token}), do: postRefresh{e.token}}
		case tokenUnreadable:
			return transition{
				next: s.in(waitingToRead{}),
				log:  logs(slog.LevelError, "can't read the refresh token", slog.String("err", e.reason)),
				do:   wait{recheck},
			}
		}
	case refreshing:
		switch e := e.(type) {
		case granted:
			assert(e.lifetime > 0, "granted with a lifetime that isn't positive")
			tokens := unsaved{
				refresh:   e.refresh,
				access:    e.access,
				lifetime:  e.lifetime,
				refreshAt: now.Add(e.lifetime * 4 / 5),
			}
			return transition{next: s.in(saving{tokens}), do: tokens.save()}
		case rejected:
			return transition{
				next: s.rejecting(p.token),
				log: logs(slog.LevelError, "sign in again: the provider rejected the refresh token",
					slog.String("error", e.code), slog.String("description", e.description)),
				do: wait{recheck},
			}
		case refreshFailed:
			return transition{
				next: s.failed(waitingToRead{}),
				log: logs(slog.LevelWarn, "refresh failed; retrying",
					slog.String("err", e.reason), slog.Duration("in", s.retry)),
				do: wait{s.retry},
			}
		}
	case saving:
		switch e := e.(type) {
		case saved:
			untilRefresh := max(p.tokens.refreshAt.Sub(now), 0) // zero if saving took that long: refresh now
			return transition{
				next: state{phase: waitingToRead{}, retry: retryMin, lastRejected: none[refreshToken]()},
				log: logs(slog.LevelInfo, "refreshed",
					slog.Duration("access_token_lifetime", p.tokens.lifetime),
					slog.Duration("next_refresh_in", untilRefresh.Round(time.Second))),
				do: wait{untilRefresh},
			}
		case saveFailed:
			// Keep the tokens and retry the save. Refreshing instead would lose the new refresh token.
			return transition{
				next: s.failed(waitingToSave{p.tokens}),
				log: logs(slog.LevelError, "can't save the new tokens; retrying",
					slog.String("err", e.reason), slog.Duration("in", s.retry)),
				do: wait{s.retry},
			}
		}
	case waitingToRead:
		switch e.(type) {
		case waitEnded:
			return transition{next: s.in(reading{}), do: readRefreshToken{}}
		case stopRequested:
			return transition{next: s.in(stopped{}), do: stop{}}
		}
	case waitingToSave:
		switch e.(type) {
		case waitEnded:
			return transition{next: s.in(saving{p.tokens}), do: p.tokens.save()}
		case stopRequested:
			return transition{
				next: s.in(stopped{}),
				log:  logs(slog.LevelError, "stopping with a new refresh token that couldn't be saved; sign in again"),
				do:   stop{},
			}
		}
	case stopped:
		// No event can follow a stop.
	default:
		panic(fmt.Sprintf("step: unknown phase %T", s.phase))
	}
	// The shell answers each command with one of the events listed beside it, so anything that
	// reaches here is a bug. Print only the types: the values may hold tokens.
	panic(fmt.Sprintf("step: event %T can't happen in phase %T", e, s.phase))
}

// in is s moved to phase p.
func (s state) in(p phase) state {
	return state{phase: p, retry: s.retry, lastRejected: s.lastRejected}
}

// failed is s moved to phase p after a failure, with the next failure's wait doubled.
func (s state) failed(p phase) state {
	return state{phase: p, retry: min(s.retry*2, retryMax), lastRejected: s.lastRejected}
}

// rejecting is s after the provider rejected token: it waits for a new sign-in.
func (s state) rejecting(token refreshToken) state {
	return state{phase: waitingToRead{}, retry: s.retry, lastRejected: some(token)}
}

// save is the command that saves these tokens.
func (u unsaved) save() command { return saveTokens{refresh: u.refresh, access: u.access} }

// logs is a single log line, as a list.
func logs(level slog.Level, msg string, attrs ...slog.Attr) []logLine {
	return []logLine{{level: level, msg: msg, attrs: attrs}}
}

// assert panics if an invariant doesn't hold. A clear crash beats carrying on with a broken state.
func assert(ok bool, invariant string) {
	if !ok {
		panic("invariant violated: " + invariant)
	}
}
