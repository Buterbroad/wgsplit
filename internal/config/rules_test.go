package config

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestDefaultsAndEdit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.yaml")
	if err := EnsureFile(path); err != nil {
		t.Fatal(err)
	}
	r, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.Services, []string{"openai", "anthropic", "google-gemini"}) || len(r.Presets) != 0 {
		t.Fatalf("%v", r.Services)
	}
	before, _ := os.ReadFile(path)
	if ch, err := EditDomains(path, []string{"https://perplexity.ai/x", "*.perplexity.ai", "perplexity.ai"}, true); err != nil || len(ch) != 2 {
		t.Fatal(ch, err)
	}
	r, err = Load(path)
	if err != nil || !slices.Equal(r.CustomDomains, []string{"perplexity.ai", "*.perplexity.ai"}) {
		t.Fatal(r, err)
	}
	if ch, err := EditDomains(path, []string{"perplexity.ai", "*.perplexity.ai"}, false); err != nil || len(ch) != 2 {
		t.Fatal(ch, err)
	}
	after, _ := os.ReadFile(path)
	if want := strings.Replace(string(before), "custom_domains: []", "custom_domains:", 1); string(after) != want {
		t.Fatalf("файл изменился:\n%s", after)
	}
	if ch, err := EditDomains(path, []string{"a.example"}, true); err != nil || len(ch) != 1 {
		t.Fatal(ch, err)
	}
}

func TestReject(t *testing.T) {
	base := "dns: {direct_upstreams: [a], tunnel_upstreams: [b]}\n"
	if _, err := Parse([]byte(base)); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"custom_cidrs: [0.0.0.0/0]", "unknown: 1", "custom_domains: ['*']", "interface: 'a b'"} {
		if _, err := Parse([]byte(base + s)); err == nil {
			t.Errorf("принято: %s", s)
		}
	}
}

func TestToggle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(path, oldRules(t), 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	if err := SetPreset(path, "claude", false); err != nil {
		t.Fatal(err)
	}
	r, err := Load(path)
	if err != nil || slices.Contains(r.Domains(), "claude.ai") || !slices.Contains(r.Domains(), "challenges.cloudflare.com") {
		t.Fatal(r, err)
	}
	if err := SetPreset(path, "claude", true); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Fatal("включение не вернуло файл к исходному виду")
	}
	if err := SetPreset(path, "nope", true); err == nil {
		t.Fatal("принят неизвестный пресет")
	}
	if _, err := SetDomains(path, []string{"*.intercom.io"}, false, nil); err != nil {
		t.Fatal(err)
	}
	if r, err = Load(path); err != nil || slices.Contains(r.Domains(), "*.intercom.io") || !slices.Contains(r.Domains(), "claude.ai") {
		t.Fatal(r, err)
	}
	if _, err := SetDomains(path, []string{"*.intercom.io"}, true, nil); err != nil {
		t.Fatal(err)
	}
	if r, err = Load(path); err != nil || !slices.Contains(r.Domains(), "*.intercom.io") {
		t.Fatal(r, err)
	}
	if _, err := SetDomains(path, []string{"chatgptcom.example"}, false, nil); err == nil {
		t.Fatal("неизвестное правило должно отклоняться")
	}
	// Файл предыдущей версии без disabled_domains.
	old := strings.Replace(string(before), "disabled_domains: []", "", 1)
	if err := os.WriteFile(path, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := SetDomains(path, []string{"chatgpt.com"}, false, nil); err != nil {
		t.Fatal(err)
	}
	if r, err = Load(path); err != nil || slices.Contains(r.Domains(), "chatgpt.com") || !slices.Contains(r.Domains(), "*.chatgpt.com") {
		t.Fatal(r, err)
	}
}

func TestModes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.yaml")
	for _, old := range []bool{false, true} {
		b := slices.Clone(defaultRules)
		if old { // файл прежней версии без новых ключей
			b = b[bytes.Index(b, []byte("interface:")):]
		}
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
		if r, err := Load(path); err != nil || r.Mode() != ModeSelected {
			t.Fatal(r, err)
		}
		steps := []struct {
			f    func() error
			want string
		}{
			{func() error { return SetMode(path, ModeWestern) }, ModeWestern},
			{func() error { return SetAllTraffic(path, true) }, ModeAll},
			{func() error { return SetAllTraffic(path, false) }, ModeWestern},
			{func() error { return SetMode(path, ModeAll) }, ModeAll},
			{func() error { return SetMode(path, ModeSelected) }, ModeSelected},
		}
		for i, s := range steps {
			if err := s.f(); err != nil {
				t.Fatal(i, err)
			}
			if r, err := Load(path); err != nil || r.Mode() != s.want {
				t.Fatal(i, r, err)
			}
		}
		if SetMode(path, "mars") == nil {
			t.Fatal("принят неизвестный режим")
		}
		if ch, err := EditServices(path, []string{"Telegram", "discord", "telegram"}, true); err != nil || len(ch) != 2 {
			t.Fatal(ch, err)
		}
		if _, err := EditServices(path, []string{"telegram"}, false); err != nil {
			t.Fatal(err)
		}
		want := []string{"openai", "anthropic", "google-gemini", "discord"}
		if old {
			want = want[3:]
		}
		if r, err := Load(path); err != nil || !slices.Equal(r.Services, want) {
			t.Fatal(r, err)
		}
	}
}

func oldRules(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/rules-1.4.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMigrate(t *testing.T) {
	const three = "openai anthropic google-gemini"
	old := string(oldRules(t))
	off := func(s, preset string) string {
		return strings.Replace(s, "  "+preset+":\n    enabled: true", "  "+preset+":\n    enabled: false", 1)
	}
	for name, c := range map[string]struct{ in, services, custom, disabled string }{
		"как было":          {old, three, "", ""},
		"выключен":          {off(old, "claude"), "openai google-gemini", "", ""},
		"все":               {off(off(off(old, "claude"), "openai"), "gemini"), "", "", ""},
		"есть сервисы":      {strings.Replace(old, "services: []", "services:\n  - discord\n  - \"openai\"", 1), "discord openai anthropic google-gemini", "", ""},
		"свой домен":        {strings.Replace(old, "      - claude.ai\n", "      - claude.ai\n      - my.example\n", 1), three, "my.example", ""},
		"выключено правило": {strings.Replace(old, "disabled_domains: []", "disabled_domains:\n  - \"*.intercom.io\"", 1), three, "", "*.intercom.io"},
		"старый файл":       {old[strings.Index(old, "interface:"):], three, "", ""},
		"Windows":           {strings.ReplaceAll(old, "\n", "\r\n"), three, "", ""},
	} {
		path := filepath.Join(t.TempDir(), "rules.yaml")
		if err := os.WriteFile(path, []byte(c.in), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := Migrate(path); err != nil {
			t.Fatal(name, err)
		}
		r, err := Load(path)
		if err != nil || len(r.Presets) != 0 || strings.Join(r.Services, " ") != c.services ||
			strings.Join(r.CustomDomains, " ") != c.custom || strings.Join(r.DisabledDomains, " ") != c.disabled {
			b, _ := os.ReadFile(path)
			t.Errorf("%s: %v\n%s", name, err, b)
		}
		if b, _ := os.ReadFile(path + ".bak"); string(b) != c.in {
			t.Error(name, "нет копии прежнего файла")
		}
		first, _ := os.ReadFile(path)
		if err := Migrate(path); err != nil {
			t.Fatal(err)
		}
		if again, _ := os.ReadFile(path); !bytes.Equal(first, again) {
			t.Error(name, "повторный запуск изменил файл")
		}
	}

	// Свой пресет остаётся, встроенные уходят.
	path := filepath.Join(t.TempDir(), "rules.yaml")
	own := strings.Replace(old, "  claude:\n", "  work:\n    enabled: true\n    domains:\n      - corp.example\n\n  claude:\n", 1)
	if err := os.WriteFile(path, []byte(own), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(path); err != nil {
		t.Fatal(err)
	}
	if r, err := Load(path); err != nil || len(r.Presets) != 1 || !slices.Contains(r.Domains(), "corp.example") || len(r.Services) != 3 {
		t.Error("свой пресет потерян", r, err)
	}
	// Запись в одну строку построчно не разобрать: всё работает как прежде.
	flow := []byte("dns: {direct_upstreams: [a], tunnel_upstreams: [b]}\npresets: {openai: {enabled: true, domains: [chatgpt.com]}}\n")
	if err := os.WriteFile(path, flow, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(path); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); !bytes.Equal(b, flow) {
		t.Error("файл в одну строку изменён")
	}
}
