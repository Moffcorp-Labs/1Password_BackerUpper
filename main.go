// BackerUpper backs up all 1Password vaults a service account can read
// to one age-encrypted archive, then exits.
//
// With the argument "check" it tests the configuration and makes no backup.
//
// Exit codes: 0 complete backup, 1 no backup, 2 incomplete backup.
package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"filippo.io/age"
)

type config struct {
	Dir        string
	Recipients []age.Recipient
	Retention  int // days
}

func loadConfig() (config, error) {
	cfg := config{Dir: "/backup", Retention: 7}

	// op reads the token from the environment. A secret file is the
	// alternative for Docker and Kubernetes secrets.
	if os.Getenv("OP_SERVICE_ACCOUNT_TOKEN") == "" {
		path := os.Getenv("OP_SERVICE_ACCOUNT_TOKEN_FILE")
		if path == "" {
			return cfg, errors.New("set OP_SERVICE_ACCOUNT_TOKEN or OP_SERVICE_ACCOUNT_TOKEN_FILE")
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return cfg, err
		}
		os.Setenv("OP_SERVICE_ACCOUNT_TOKEN", strings.TrimSpace(string(b)))
	}

	// ParseRecipients accepts each native age key type, also the
	// post-quantum keys (age1pq1...) that age-keygen now makes by default.
	r, err := age.ParseRecipients(strings.NewReader(os.Getenv("AGE_RECIPIENT")))
	if err != nil {
		return cfg, errors.New("AGE_RECIPIENT must be an age public key (age1...): " + err.Error())
	}
	cfg.Recipients = r

	if v := os.Getenv("BACKUP_DIR"); v != "" {
		cfg.Dir = v
	}
	if v := os.Getenv("RETENTION_DAYS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return cfg, errors.New("RETENTION_DAYS must be a whole number of 1 or more")
		}
		cfg.Retention = n
	}
	return cfg, nil
}

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))

	cfg, err := loadConfig()
	if err != nil {
		slog.Error("configuration", "error", err.Error())
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if len(os.Args) > 1 {
		if len(os.Args) > 2 || os.Args[1] != "check" {
			slog.Error("unknown arguments: the only argument is \"check\"")
			os.Exit(1)
		}
		if err := check(ctx, cfg); err != nil {
			slog.Error("check failed", "error", err.Error())
			os.Exit(1)
		}
		return
	}

	failures, err := run(ctx, cfg)
	switch {
	case err != nil:
		slog.Error("backup failed, no archive written", "error", err.Error())
		os.Exit(1)
	case failures > 0:
		slog.Error("backup is INCOMPLETE, old backups were not pruned", "failures", failures)
		os.Exit(2)
	}
}
