package control

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"wgsplit/internal/config"
	"wgsplit/internal/paths"
)

func TestToggle(t *testing.T) {
	dir := t.TempDir()
	p := paths.Paths{Config: dir, State: dir}
	file := filepath.Join(dir, "rules.yaml")
	if err := os.WriteFile(file, []byte("services:\n  - \"openai\"\n  - \"anthropic\"\ndisabled_domains: []\ndns:\n  direct_upstreams: [\"udp://8.8.8.8\"]\n  tunnel_upstreams: [\"udp://1.1.1.1\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	load := func() *config.Rules {
		t.Helper()
		r, err := config.Load(file)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, name := range []string{"nosuch", "nosuch.example"} {
		if Toggle(p, file, name, false) == nil {
			t.Errorf("%s: ожидалась ошибка", name)
		}
	}
	for range 2 { // повторное выключение не ошибка
		if err := Toggle(p, file, "claude", false); err != nil {
			t.Fatal(err)
		}
	}
	if s := load().Services; !slices.Equal(s, []string{"openai"}) {
		t.Fatal(s)
	}
	if err := Toggle(p, file, "claude", true); err != nil {
		t.Fatal(err)
	}
	if s := load().Services; !slices.Contains(s, "anthropic") {
		t.Fatal(s)
	}
	if err := Toggle(p, file, "*.livekit.cloud", false); err != nil {
		t.Fatal(err)
	}
	if !load().Disabled("*.livekit.cloud") {
		t.Error("правило не выключено")
	}
}
