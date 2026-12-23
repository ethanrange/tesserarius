//go:build linux || darwin

// Command tesserarius keeps one OAuth sign-in alive when the provider rotates refresh tokens. See
// README.md. It builds only for Linux and macOS, because it uses flock(2).
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/ethanrange/tesserarius/internal/shell"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	signIn := len(os.Args) == 2 && os.Args[1] == "sign-in"
	if len(os.Args) > 1 && !signIn {
		fmt.Fprintln(os.Stderr, "usage: tesserarius [sign-in < refresh_token]")
		os.Exit(2)
	}
	c, err := shell.LoadConfig()
	if err != nil {
		log.Error("bad configuration", "err", err)
		os.Exit(2)
	}
	if signIn {
		if err := shell.SignIn(c, os.Stdin); err != nil {
			log.Error("can't sign in", "err", err)
			os.Exit(1)
		}
		log.Info("signed in")
		return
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
