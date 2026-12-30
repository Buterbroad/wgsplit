package i18n

import (
	"encoding/json"
	"errors"
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var (
	dump     = flag.String("dump", "", "записать ключи перевода в файл")
	cyrillic = regexp.MustCompile(`[А-Яа-яЁё]`)
	holes    = regexp.MustCompile(`%(\[\d+\])?[-+.\d]*[a-z]|\{\d\}`)
)

// Строки, которые не показываются пользователю.
var skip = map[string]bool{"# создано wgsplit": true, "# Правила wgsplit": true}

// keys собирает русские тексты из кода, окна и rules.yaml.
func keys(t *testing.T) []string {
	set := map[string]bool{"@name": true, "@usage": true}
	err := filepath.WalkDir("../..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.HasSuffix(path, "catalog.go") {
			return err
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if l, ok := n.(*ast.BasicLit); ok && l.Kind == token.STRING {
				if s, err := strconv.Unquote(l.Value); err == nil && cyrillic.MatchString(s) && !skip[s] {
					set[s] = true
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	read := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	js := regexp.MustCompile(`(?m)(^| )//.*$`).ReplaceAllString(read("../gui/ui/app.js"), "")
	for _, m := range regexp.MustCompile(`"([^"\n]*)"`).FindAllStringSubmatch(js, -1) {
		if cyrillic.MatchString(m[1]) {
			set[m[1]] = true
		}
	}
	for _, m := range regexp.MustCompile(`>([^<>]+)<|(?:placeholder|aria-label)="([^"]*)"`).FindAllStringSubmatch(read("../gui/ui/index.html"), -1) {
		if s := strings.TrimSpace(m[1] + m[2]); cyrillic.MatchString(s) {
			set[s] = true
		}
	}
	for _, m := range regexp.MustCompile(`(?m)^( *)# .*(\n *# .*)*`).FindAllString(read("../config/rules.default.yaml"), -1) {
		set[regexp.MustCompile(`(?m)^ *# `).ReplaceAllString(m, "")] = true
	}
	return slices.Sorted(maps.Keys(set))
}

// TestComplete: у каждого языка есть все строки, а подстановки совпадают.
func TestComplete(t *testing.T) {
	want := keys(t)
	if *dump != "" {
		b, _ := json.Marshal(want)
		if err := os.WriteFile(*dump, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for code, table := range tables {
		if code == "ru" {
			continue
		}
		for _, k := range want {
			v, ok := table[k]
			if !ok || v == "" {
				t.Errorf("%s: нет перевода %q", code, k)
				continue
			}
			if k[0] == '@' {
				continue
			}
			if !slices.Equal(holes.FindAllString(k, -1), holes.FindAllString(v, -1)) {
				t.Errorf("%s: подстановки в %q и %q", code, k, v)
			}
			if strings.HasPrefix(k, " ") != strings.HasPrefix(v, " ") || strings.HasSuffix(k, "\n") != strings.HasSuffix(v, "\n") || strings.HasSuffix(k, " ") != strings.HasSuffix(v, " ") {
				t.Errorf("%s: края строки %q", code, v)
			}
		}
		for k := range table {
			if !slices.Contains(want, k) {
				t.Errorf("%s: лишняя строка %q", code, k)
			}
		}
	}
}

// TestWindowLabels: подписи окна проходят через t() или act().
func TestWindowLabels(t *testing.T) {
	b, err := os.ReadFile("../gui/ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := regexp.MustCompile(`(?m)(^| )//.*$`).ReplaceAllString(string(b), "")
	// Здесь t() получает строку через переменную.
	js = regexp.MustCompile(`const u = \[.*\];|t\(x\.tunnel \? .*, x\.ms\)`).ReplaceAllString(js, "")
	js = regexp.MustCompile(`\b(t|act)\("[^"\n]*"`).ReplaceAllString(js, "")
	for _, m := range regexp.MustCompile(`"[^"\n]*"`).FindAllString(js, -1) {
		if cyrillic.MatchString(m) {
			t.Errorf("app.js: %s не переводится", m)
		}
	}
}

func TestMessage(t *testing.T) {
	defer Set("ru")
	base := errors.New("base")
	err := Errorf("профиль %s: %w", "x", base)
	if !errors.Is(err, base) || err.Error() != "профиль x: base" {
		t.Fatal(err)
	}
	Set("en")
	if got := err.Error(); got != "profile x: base" {
		t.Error("ошибка переводится при показе:", got)
	}
	if Set("xx") || Current() != "en" {
		t.Error("неизвестный язык не должен включаться")
	}
	t.Setenv("LC_ALL", "")
	t.Setenv("LC_MESSAGES", "")
	for env, want := range map[string]string{"pl_PL.UTF-8": "en", "ru": "ru", "C.UTF-8": "en", "fr_FR": "en"} {
		t.Setenv("LANG", env)
		if got := Detect(); got != want {
			t.Errorf("%s: %s", env, got)
		}
	}
}
