// Package match сопоставляет DNS-имена со списком правил.
package match

import (
	"net/netip"
	"strings"

	"wgsplit/internal/i18n"

	"golang.org/x/net/idna"
)

// Matcher неизменяем после создания, поэтому безопасен для конкурентного чтения.
type Matcher struct {
	exact    map[string]string
	suffix   map[string]string
	patterns []pattern
}

// pattern — правило, которое нельзя найти по таблице.
type pattern struct {
	test  func(string) bool
	label string
}

// Normalize приводит правило к каноническому виду. Принимает домен, "*.домен"
// или URL целиком: схема, путь и порт отбрасываются.
func Normalize(rule string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(rule))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSuffix(s, ".")
	wildcard := strings.HasPrefix(s, "*.")
	host := strings.TrimPrefix(s, "*.")
	if host == "" || strings.Contains(host, "*") {
		return "", i18n.Errorf("недопустимое правило %q: «*» разрешена только в начале, как *.example.com", rule)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", i18n.Errorf("%q — это IP-адрес, добавьте его в custom_cidrs", rule)
	}
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return "", i18n.Errorf("недопустимый домен %q: %w", rule, err)
	}
	if !strings.Contains(ascii, ".") {
		return "", i18n.Errorf("правило %q слишком широкое: нужен домен минимум из двух частей", rule)
	}
	if wildcard {
		return "*." + ascii, nil
	}
	return ascii, nil
}

// New строит Matcher. "example.com" совпадает только с самим доменом,
// "*.example.com" — с поддоменами любой глубины, но не с example.com.
func New(rules []string) (*Matcher, error) {
	m := Empty()
	for _, r := range rules {
		n, err := Normalize(r)
		if err != nil {
			return nil, err
		}
		if base, ok := strings.CutPrefix(n, "*."); ok {
			m.suffix[base] = n
		} else {
			m.exact[n] = n
		}
	}
	return m, nil
}

// Empty создаёт Matcher для правил из базы; они добавляются до первого Match.
func Empty() *Matcher { return &Matcher{exact: map[string]string{}, suffix: map[string]string{}} }

// AddFull добавляет один домен, AddTree — домен со всеми поддоменами. Проверки
// Normalize здесь нет: база содержит и зоны целиком, например «ru».
func (m *Matcher) AddFull(domain, label string) {
	if m.exact[domain] == "" {
		m.exact[domain] = label
	}
}

func (m *Matcher) AddTree(domain, label string) {
	m.AddFull(domain, label)
	if m.suffix[domain] == "" {
		m.suffix[domain] = label
	}
}

// AddRule добавляет нормализованное правило: «example.com» или «*.example.com».
func (m *Matcher) AddRule(rule, label string) {
	if d, ok := strings.CutPrefix(rule, "*."); !ok {
		m.AddFull(rule, label)
	} else if m.suffix[d] == "" {
		m.suffix[d] = label
	}
}

// AddTest добавляет произвольную проверку имени.
func (m *Matcher) AddTest(test func(string) bool, label string) {
	m.patterns = append(m.patterns, pattern{test, label})
}

// Match возвращает сработавшее правило.
func (m *Matcher) Match(name string) (string, bool) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if r, ok := m.lookup(name); ok {
		return r, true
	}
	for _, p := range m.patterns {
		if p.test(name) {
			return p.label, true
		}
	}
	return "", false
}

func (m *Matcher) lookup(name string) (string, bool) {
	if r, ok := m.exact[name]; ok {
		return r, true
	}
	for {
		i := strings.IndexByte(name, '.')
		if i < 0 {
			return "", false
		}
		name = name[i+1:]
		if r, ok := m.suffix[name]; ok {
			return r, true
		}
	}
}
