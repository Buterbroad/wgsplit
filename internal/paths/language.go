package paths

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"

	"wgsplit/internal/config"
	"wgsplit/internal/i18n"
)

func (p Paths) languageFile() string { return filepath.Join(p.Config, "language") }

// LoadLanguage включает сохранённый язык. Пока он не выбран, берётся язык
// системы, а у тех, кто обновился с русской версии, остаётся русский.
func (p Paths) LoadLanguage() (saved bool) {
	if b, err := os.ReadFile(p.languageFile()); err == nil && i18n.Set(strings.TrimSpace(string(b))) {
		return true
	}
	if b, err := os.ReadFile(p.Rules()); err == nil && bytes.HasPrefix(b, []byte("# Правила wgsplit")) {
		i18n.Set("ru")
		return false
	}
	i18n.Set(i18n.Detect())
	return false
}

// SetLanguage сохраняет язык для программы, окна и службы.
func (p Paths) SetLanguage(code string) error {
	if !i18n.Set(code) {
		return i18n.Errorf("языка %q нет, доступны: %s", code, i18n.Codes())
	}
	return config.WriteAtomic(p.languageFile(), []byte(code+"\n"), 0o600)
}
