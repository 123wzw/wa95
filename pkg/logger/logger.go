package logger

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

type Level int

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
	LevelFatal
)

func (l Level) String() string {
	switch l {
	case LevelDebug:
		return "DEBUG"
	case LevelInfo:
		return "INFO"
	case LevelWarn:
		return "WARN"
	case LevelError:
		return "ERROR"
	case LevelFatal:
		return "FATAL"
	default:
		return "UNKNOWN"
	}
}

type Config struct {
	Level             string   `yaml:"level"`
	EnableFile        bool     `yaml:"enable_file"`
	RedactPayloadFields []string `yaml:"redact_payload_fields"`
}

type Logger struct {
	mu       sync.Mutex
	level    Level
	writers  []io.Writer
	redactSet map[string]struct{}
}

var (
	instance *Logger
	once     sync.Once
)

func Init(cfg Config) *Logger {
	once.Do(func() {
		lvl := parseLevel(cfg.Level)
		redactSet := make(map[string]struct{})
		for _, f := range cfg.RedactPayloadFields {
			redactSet[strings.ToLower(f)] = struct{}{}
		}

		writers := []io.Writer{os.Stdout}

		instance = &Logger{
			level:     lvl,
			writers:   writers,
			redactSet: redactSet,
		}
	})
	return instance
}

func Get() *Logger {
	if instance == nil {
		return Init(Config{Level: "warn", EnableFile: false})
	}
	return instance
}

func parseLevel(s string) Level {
	switch strings.ToLower(s) {
	case "debug":
		return LevelDebug
	case "info":
		return LevelInfo
	case "warn", "warning":
		return LevelWarn
	case "error":
		return LevelError
	case "fatal":
		return LevelFatal
	default:
		return LevelWarn
	}
}

func (l *Logger) log(lvl Level, format string, args ...interface{}) {
	if lvl < l.level {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	ts := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	msg := fmt.Sprintf(format, args...)
	line := fmt.Sprintf("[%s] [%s] %s\n", ts, lvl.String(), msg)

	for _, w := range l.writers {
		_, _ = w.Write([]byte(line))
	}
}

func Debug(format string, args ...interface{}) { Get().log(LevelDebug, format, args...) }
func Info(format string, args ...interface{})  { Get().log(LevelInfo, format, args...) }
func Warn(format string, args ...interface{})  { Get().log(LevelWarn, format, args...) }
func Error(format string, args ...interface{}) { Get().log(LevelError, format, args...) }
func Fatal(format string, args ...interface{}) {
	Get().log(LevelFatal, format, args...)
	os.Exit(1)
}

func (l *Logger) IsRedacted(field string) bool {
	_, ok := l.redactSet[strings.ToLower(field)]
	return ok
}

func RedactID(id string) string {
	if len(id) <= 8 {
		return strings.Repeat("*", len(id))
	}
	return id[:4] + "****" + id[len(id)-4:]
}

func RedactBytes(b []byte) string {
	if len(b) == 0 {
		return "<empty>"
	}
	return fmt.Sprintf("<len=%d,sha256_prefix=%x>", len(b), fastHashPrefix(b))
}

func fastHashPrefix(b []byte) []byte {
	h := make([]byte, 4)
	for i, v := range b {
		h[i%4] ^= v
	}
	return h
}
