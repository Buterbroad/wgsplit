// Package paths хранит расположение файлов wgsplit.
package paths

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"wgsplit/internal/config"
	"wgsplit/internal/i18n"
)

type Paths struct {
	Config string // rules.yaml и profiles/
	State  string
	Log    string // файл журнала
	Socket string
}

func (p Paths) Rules() string    { return filepath.Join(p.Config, "rules.yaml") }
func (p Paths) Profiles() string { return filepath.Join(p.Config, "profiles") }

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)

func (p Paths) Profile(name string) (string, error) {
	if !nameRe.MatchString(name) {
		return "", i18n.Errorf("имя профиля %q: допустимы латинские буквы, цифры, «-» и «_», до 32 символов", name)
	}
	return filepath.Join(p.Profiles(), name+".conf"), nil
}

func (p Paths) ListProfiles() ([]string, error) {
	es, err := os.ReadDir(p.Profiles())
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range es {
		if n, ok := strings.CutSuffix(e.Name(), ".conf"); ok && nameRe.MatchString(n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (p Paths) activeFile() string { return filepath.Join(p.State, "active") }

func (p Paths) Active() (string, error) {
	b, err := os.ReadFile(p.activeFile())
	if errors.Is(err, os.ErrNotExist) {
		return "", i18n.New("профиль не выбран: выполните wgsplit import файл.conf")
	}
	return strings.TrimSpace(string(b)), err
}

func (p Paths) SetActive(name string) error {
	return config.WriteAtomic(p.activeFile(), []byte(name+"\n"), 0o600)
}

func (p Paths) ClearActive() error { return os.Remove(p.activeFile()) }

// Prepare создаёт каталоги с закрытыми правами и rules.yaml по умолчанию.
func (p Paths) Prepare() error {
	for _, d := range []string{p.Config, p.Profiles(), p.State, filepath.Dir(p.Log), filepath.Dir(p.Socket)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	if err := protect(p); err != nil {
		return err
	}
	if err := config.EnsureFile(p.Rules()); err != nil {
		return err
	}
	return config.Migrate(p.Rules())
}
