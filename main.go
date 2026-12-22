//go:build linux || darwin

// Command tesserarius keeps one OAuth sign-in alive when the provider rotates refresh tokens: each
// refresh returns a new refresh token, and the old one stops working. It is the token's only holder.
// Before the access token expires it refreshes, saves the new refresh token, and only then writes the
// new access token to a file for another program (such as a proxy) to read.
//
// The decisions are a pure state machine in core.go; shell.go carries out its commands.
//
// It builds only for Linux and macOS, because it uses flock(2).
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

const version = "0.1.0-dev"

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	c, err := loadConfig()
	if err != nil {
		log.Error("bad configuration", "err", err)
		os.Exit(2)
	}
	lockFile, err := lock(c.refreshTokenFile)
	if err != nil {
		log.Error("can't start", "err", err)
		os.Exit(1)
	}
	defer lockFile.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	log.Info("starting", "version", version, "token_url", c.tokenURL)
	run(ctx, log, newClient(), c)
	log.Info("stopped")
}
