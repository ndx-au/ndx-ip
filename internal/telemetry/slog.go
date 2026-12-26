// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
)

// ErrInvalidLogConfig indicates an unsupported log format or level flag value.
var ErrInvalidLogConfig = errors.New("invalid log configuration")

// LogConfig configures structured logging for an ndx-ip daemon.
type LogConfig struct {
	Format string
	Level  string
	Daemon string
	Output io.Writer
}

// AddLogFlags registers --log-format and --log-level on fs with consistent defaults.
func AddLogFlags(fs *flag.FlagSet) (format *string, level *string) {
	format = fs.String("log-format", "text", "structured log format (text or json)")
	level = fs.String("log-level", "info", "minimum log level (debug, info, warn, error)")
	return format, level
}

// ParseLogLevel parses a strict lowercase log level string.
func ParseLogLevel(raw string) (slog.Level, error) {
	switch raw {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("%w: unsupported log level %q", ErrInvalidLogConfig, raw)
	}
}

// NewLogger validates cfg fail-closed and constructs a structured slog.Logger
// writing to cfg.Output (defaulting to os.Stderr).
func NewLogger(cfg LogConfig) (*slog.Logger, error) {
	lvl, err := ParseLogLevel(cfg.Level)
	if err != nil {
		return nil, err
	}
	out := cfg.Output
	if out == nil {
		out = os.Stderr
	}
	opts := &slog.HandlerOptions{Level: lvl}
	var handler slog.Handler
	switch cfg.Format {
	case "text":
		handler = slog.NewTextHandler(out, opts)
	case "json":
		handler = slog.NewJSONHandler(out, opts)
	default:
		return nil, fmt.Errorf("%w: unsupported log format %q", ErrInvalidLogConfig, cfg.Format)
	}
	logger := slog.New(handler)
	if cfg.Daemon != "" {
		logger = logger.With(slog.String("daemon", cfg.Daemon))
	}
	return logger, nil
}
