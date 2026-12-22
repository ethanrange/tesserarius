//go:build linux || darwin

// Command tesserarius keeps one OAuth sign-in alive when the provider rotates refresh tokens. See
// README.md. It builds only for Linux and macOS, because it uses flock(2).
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/ethanrange/tesserarius/internal/shell"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	c, err := shell.LoadConfig()
	if err != nil {
		log.Error("bad configuration", "err", err)
		os.Exit(2)
	}
	lock, err := shell.Lock(c)
	if err != nil {
		log.Error("can't start", "err", err)
		os.Exit(1)
	}
	defer lock.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	shell.Run(ctx, log, shell.NewClient(), c)
	log.Info("stopped")
}
