package base

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"

	"wgsplit/internal/country"
)

func TestBuiltin(t *testing.T) {
	b, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range popular {
		if !b.Has(p.ID) || b.Count(p.ID) == 0 || b.Count(p.ID) != len(b.Rules(p.ID)) {
			t.Error("нет в базе:", p.ID)
		}
	}
	for _, id := range aliases {
		if !b.Has(id) {
			t.Error("псевдоним ведёт в никуда:", id)
		}
	}
	for a, want := range map[string]string{"77.88.55.88": "ru", "87.240.132.67": "ru", "178.124.0.1": "by", "8.8.8.8": "", "1.1.1.1": "", "2a02:6b8::1": "ru", "2606:4700::1": ""} {
		got := ""
		for _, c := range []string{"ru", "by"} {
			if b.Geo(c).Contains(netip.MustParseAddr(a)) {
				got += c
			}
		}
		if got != want {
			t.Errorf("%s: %q, нужно %q", a, got, want)
		}
	}
	for q, want := range map[string]string{"дискорд": "discord", "chatgpt": "openai", "чат": "openai", "claude": "anthropic", "gemini": "google-gemini", "YouTube": "youtube", "twitter": "x", "open.spotify.com": "spotify", "tele": "telegram"} {
		if s := b.Search(q, 20); len(s) == 0 || s[0].ID != want {
			t.Errorf("%s: %v", q, s)
		}
	}
	if len(b.Search("", 5)) != len(popular) {
		t.Error("популярные показаны не все")
	}
}

func TestRanges(t *testing.T) {
	var p []netip.Prefix
	for _, s := range []string{"10.0.0.0/8", "10.1.0.0/16", "192.0.2.4/30", "2001:db8::/32"} {
		p = append(p, netip.MustParsePrefix(s))
	}
	r := NewRanges(p)
	for a, want := range map[string]bool{"10.200.0.1": true, "10.0.0.0": true, "11.0.0.0": false, "192.0.2.3": false, "192.0.2.7": true, "192.0.2.8": false, "2001:db8:1::": true, "::1": false} {
		if r.Contains(netip.MustParseAddr(a)) != want {
			t.Error(a)
		}
	}
}

func TestUpdate(t *testing.T) {
	d := t.TempDir()
	bad := ""
	fetch := func(_ context.Context, u string) ([]byte, error) {
		if bad != "" && strings.HasSuffix(u, bad) {
			return []byte("<html>"), nil
		}
		dlc, _ := builtin("dlc.dat")
		switch {
		case strings.HasSuffix(u, "dlc.dat"):
			return dlc, nil
		case strings.HasSuffix(u, ".sha256sum"):
			return fmt.Appendf(nil, "%x  dlc.dat\n", sha256.Sum256(dlc)), nil
		case strings.HasSuffix(u, "/ru/aggregated.json"):
			list, _ := json.Marshal(strings.Fields(string(builtinGeo()["ru"])))
			return fmt.Appendf(nil, `{"prefixes":{"ipv4":%s,"ipv6":[]}}`, list), nil
		case strings.HasSuffix(u, "/fr/aggregated.json"):
			return []byte(`{"prefixes":{"ipv4":["192.0.2.0/24"]}}`), nil // подозрительно мало
		case strings.HasSuffix(u, "/nr/aggregated.json"):
			return []byte(`{"prefixes":{"ipv4":["192.0.2.0/24"]}}`), nil // стране в пару сетей можно
		case strings.HasSuffix(u, "cidr.txt"):
			return builtin("telegram.txt")
		}
		return nil, errors.New(u)
	}
	for _, bad = range []string{"dlc.dat", "/ru/aggregated.json", "cidr.txt"} {
		if Update(context.Background(), d, []string{"ru", "nr"}, fetch) == nil {
			t.Error("принят повреждённый", bad)
		}
	}
	if b, err := Open(d); err != nil || !b.Date.IsZero() {
		t.Fatal("после неудачи должна остаться встроенная база", err)
	}
	bad = ""
	if Update(context.Background(), d, []string{"fr"}, fetch) == nil {
		t.Error("принят список, ставший втрое короче")
	}
	// Файлы прежних версий: ненужная страна уходит с диска.
	if err := os.WriteFile(file(d, "pl.txt"), []byte("192.0.2.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Update(context.Background(), d, []string{"ru", "nr"}, fetch); err != nil {
		t.Fatal(err)
	}
	if b, err := Open(d); err != nil || b.Date.IsZero() {
		t.Fatal("скачанная база не подхвачена", err)
	} else {
		if !b.Downloaded([]string{"ru", "nr"}) || b.Downloaded([]string{"pl"}) || b.Downloaded([]string{"fr"}) {
			t.Error("неверно отмечены скачанные страны")
		}
		x := netip.MustParseAddr("192.0.2.1")
		if !b.Geo("nr").Contains(x) || b.Geo("pl").Contains(x) || b.Geo("fr").Len() < 50 {
			t.Error("скачанные и встроенные адреса перепутаны")
		}
	}
}

// TestCountries: у каждой страны справочника есть встроенные адреса.
func TestCountries(t *testing.T) {
	b, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range country.Codes() {
		if b.Geo(c).Len() == 0 {
			t.Error("нет адресов:", c)
		}
	}
	for code, id := range national {
		if !b.Has(id) || len(b.CountryRules(code)) < 100 {
			t.Error("нет списка", id)
		}
	}
	for a, code := range map[string]string{"8.8.8.8": "us", "17.0.0.1": "us", "6.1.1.1": "us", "194.2.0.20": "fr", "133.11.0.1": "jp"} {
		if !b.Geo(code).Contains(netip.MustParseAddr(a)) {
			t.Error(a, code)
		}
	}
}
