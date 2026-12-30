// Package logx пишет журнал в файл с ротацией и читает его хвост.
package logx

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"

	"wgsplit/internal/i18n"
)

const maxSize = 5 << 20

type file struct {
	mu   sync.Mutex
	path string
	f    *os.File
	size int64
}

func open(path string) (*file, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	return &file{path: path, f: f, size: st.Size()}, nil
}

func (l *file) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.size+int64(len(b)) > maxSize {
		// На Windows открытый файл переименовать нельзя, поэтому сначала закрываем.
		l.f.Close()
		_ = os.Remove(l.path + ".1")
		_ = os.Rename(l.path, l.path+".1")
		n, err := open(l.path)
		if err != nil {
			return 0, err
		}
		l.f, l.size = n.f, n.size
	}
	n, err := l.f.Write(b)
	l.size += int64(n)
	return n, err
}

// New возвращает логгер, пишущий в файл и в stderr.
func New(path string, debug bool) (*slog.Logger, func(), error) {
	f, err := open(path)
	if err != nil {
		return nil, nil, err
	}
	level := slog.LevelInfo
	if debug {
		level = slog.LevelDebug
	}
	h := slog.NewTextHandler(tee{f, os.Stderr}, &slog.HandlerOptions{Level: level})
	return slog.New(translated{h}), func() { f.f.Close() }, nil
}

// translated переводит сообщения; ошибки в полях переводятся сами.
type translated struct{ slog.Handler }

func (h translated) Handle(ctx context.Context, r slog.Record) error {
	r.Message = i18n.T(r.Message)
	return h.Handler.Handle(ctx, r)
}

func (h translated) WithAttrs(a []slog.Attr) slog.Handler {
	return translated{h.Handler.WithAttrs(a)}
}

func (h translated) WithGroup(n string) slog.Handler { return translated{h.Handler.WithGroup(n)} }

// tee не прекращает запись в файл, если stderr недоступен (служба Windows).
type tee struct{ main, extra io.Writer }

func (t tee) Write(b []byte) (int, error) {
	_, _ = t.extra.Write(b)
	return t.main.Write(b)
}

// Tail печатает последние n строк и при follow ждёт новые.
func Tail(ctx context.Context, path string, n int, follow bool, out io.Writer) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return i18n.New("журнала ещё нет: wgsplit не запускался")
	}
	if err != nil {
		return err
	}
	pos := int64(len(b))
	start := len(bytes.TrimRight(b, "\n"))
	for ; n > 0 && start >= 0; n-- {
		start = bytes.LastIndexByte(b[:max(start, 0)], '\n')
	}
	if _, err := out.Write(b[start+1:]); err != nil || !follow {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(500 * time.Millisecond):
		}
		st, err := os.Stat(path)
		if err != nil {
			continue
		}
		if st.Size() < pos {
			pos = 0 // файл сменился при ротации
		}
		if st.Size() == pos {
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		c, err := io.Copy(out, io.NewSectionReader(f, pos, st.Size()-pos))
		f.Close()
		pos += c
		if err != nil {
			return err
		}
	}
}
