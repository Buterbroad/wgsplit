// Package i18n переводит сообщения wgsplit. Ключ перевода — русский текст из
// кода, переводы лежат в locales/<язык>.json. Новый язык — это новый файл.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"sync/atomic"
)

//go:embed locales/*.json
var files embed.FS

type Language struct {
	Code string `json:"code"`
	Name string `json:"name"`
}

var (
	tables    = map[string]map[string]string{}
	languages []Language
	current   atomic.Value
)

func init() {
	list, err := fs.Glob(files, "locales/*.json")
	if err != nil {
		panic(err)
	}
	for _, f := range list {
		b, err := files.ReadFile(f)
		if err != nil {
			panic(err)
		}
		t := map[string]string{}
		if err := json.Unmarshal(b, &t); err != nil {
			panic(f + ": " + err.Error())
		}
		code := strings.TrimSuffix(strings.TrimPrefix(f, "locales/"), ".json")
		tables[code] = t
		languages = append(languages, Language{code, t["@name"]})
	}
	current.Store("ru")
}

// Files — файлы переводов для окна.
func Files() fs.FS {
	f, err := fs.Sub(files, "locales")
	if err != nil {
		panic(err)
	}
	return f
}

func Languages() []Language { return slices.Clone(languages) }

func Current() string { return current.Load().(string) }

// Set выбирает язык и сообщает, есть ли он.
func Set(code string) bool {
	if _, ok := tables[code]; !ok {
		return false
	}
	current.Store(code)
	return true
}

// Codes — коды языков через запятую, для справки.
func Codes() string { return strings.Join(slices.Sorted(maps.Keys(tables)), ", ") }

// Detect определяет язык системы; если перевода нет, берётся английский.
func Detect() string {
	tags := append([]string{}, systemLanguages()...)
	for _, v := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if s := os.Getenv(v); s != "" {
			tags = append(tags, s)
			break
		}
	}
	for _, t := range tags {
		code := strings.ToLower(t)
		if i := strings.IndexAny(code, "-_.@"); i >= 0 {
			code = code[:i]
		}
		if _, ok := tables[code]; ok {
			return code
		}
	}
	return "en"
}

// T возвращает перевод, а если его нет — английский или исходный текст.
func T(s string) string {
	for _, l := range []string{Current(), "en"} {
		if v, ok := tables[l][s]; ok {
			return v
		}
		if l == "ru" {
			break
		}
	}
	return s
}

// message — ошибка, которая переводится при показе, а не при создании.
type message struct {
	format string
	args   []any
	err    error
}

func (m *message) Error() string {
	if m.args == nil {
		return T(m.format)
	}
	return fmt.Errorf(T(m.format), m.args...).Error()
}

func (m *message) Unwrap() error { return m.err }

// New — как errors.New.
func New(text string) error { return &message{format: text} }

// Errorf — как fmt.Errorf, включая %w.
func Errorf(format string, args ...any) error {
	return &message{format, args, fmt.Errorf(format, args...)}
}

func Sprintf(format string, args ...any) string { return fmt.Sprintf(T(format), args...) }

func Printf(format string, args ...any) { fmt.Printf(T(format), args...) }

func Fprintf(w io.Writer, format string, args ...any) { fmt.Fprintf(w, T(format), args...) }
