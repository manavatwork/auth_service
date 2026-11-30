package logger

import (
	"io"
	"log/slog"
	"os"
)

// Logger splits structured JSON logs cleanly between stdout (info/access logs)
// and stderr (warnings and errors).
type Logger struct {
	Out *slog.Logger
	Err *slog.Logger
}

// New creates a Logger writing info/access events to stdout and warnings/errors to stderr.
func New() *Logger {
	return NewWithWriters(os.Stdout, os.Stderr)
}

// NewWithWriters creates a Logger with custom output writers (useful in tests).
func NewWithWriters(stdout, stderr io.Writer) *Logger {
	outHandler := slog.NewJSONHandler(stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})
	errHandler := slog.NewJSONHandler(stderr, &slog.HandlerOptions{
		Level: slog.LevelWarn,
	})
	return &Logger{
		Out: slog.New(outHandler),
		Err: slog.New(errHandler),
	}
}

func (l *Logger) Info(msg string, args ...any) {
	l.Out.Info(msg, args...)
}

func (l *Logger) Warn(msg string, args ...any) {
	l.Err.Warn(msg, args...)
}

func (l *Logger) Error(msg string, args ...any) {
	l.Err.Error(msg, args...)
}
