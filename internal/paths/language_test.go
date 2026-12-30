package paths

import (
	"os"
	"testing"

	"wgsplit/internal/i18n"
)

func TestLanguage(t *testing.T) {
	defer i18n.Set("ru")
	t.Setenv("LC_ALL", "de_DE.UTF-8")
	p := Paths{Config: t.TempDir()}
	if p.LoadLanguage() || i18n.Current() != i18n.Detect() {
		t.Error("без выбора нужен язык системы:", i18n.Current())
	}
	if err := os.WriteFile(p.Rules(), []byte("# Правила wgsplit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p.LoadLanguage() || i18n.Current() != "ru" {
		t.Error("после обновления нужен русский:", i18n.Current())
	}
	if p.SetLanguage("xx") == nil {
		t.Error("неизвестный язык принят")
	}
	if err := p.SetLanguage("en"); err != nil {
		t.Fatal(err)
	}
	i18n.Set("ru")
	if !p.LoadLanguage() || i18n.Current() != "en" {
		t.Error("выбор не сохранился:", i18n.Current())
	}
	// Язык, который был выбран раньше, могли убрать из программы.
	if err := os.WriteFile(p.languageFile(), []byte("pl\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p.LoadLanguage() || i18n.Current() != "ru" {
		t.Error("вместо убранного языка нужен русский:", i18n.Current())
	}
}
