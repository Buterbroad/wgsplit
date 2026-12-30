package policy

import (
	"net/netip"
	"slices"
	"testing"

	"wgsplit/internal/base"
	"wgsplit/internal/config"
)

func TestModes(t *testing.T) {
	open := func() (*base.Base, error) { return base.Open(t.TempDir()) }
	const ru, by, us = "77.88.55.88", "178.124.0.1", "8.8.8.8"
	r := &config.Rules{
		SplitMode: config.ModeSelected, Services: []string{"youtube", "discord", "nope"},
		CustomDomains: []string{"my.example"}, Presets: map[string]config.Preset{"openai": {Enabled: true, Domains: []string{"chatgpt.com"}}},
	}
	type row struct {
		name, ip                        string
		selected, russian, western, all bool
	}
	rows := []row{
		{"my.example", ru, true, true, true, true}, // свои домены — всегда в туннель
		{"chatgpt.com", us, true, false, true, true},
		{"r1---sn-abc.googlevideo.com", by, true, false, true, true}, // кеш YouTube в сети провайдера
		{"r1---sn-abc.googlevideo.com", ru, true, false, true, true},
		{"gateway.discord.gg", us, true, false, true, true},
		{"notdiscord.gg", us, false, false, true, true},
		{"gosuslugi.ru", us, false, true, false, true},
		{"пример.рф", us, false, false, true, true}, // не punycode: до DNS такое не доходит
		{"xn--e1afmkfd.xn--p1ai", us, false, true, false, true},
		{"yandex.com", us, false, true, false, true},
		{"vk.com", us, false, true, false, true},
		{"onliner.by", us, false, false, false, true},
		{"unknown-site.test", ru, false, true, false, true},
		{"unknown-site.test", by, false, false, false, true},
		{"unknown-site.test", us, false, false, true, true},
	}
	check := func(mode string, want func(row) bool) {
		r.AllTraffic = mode == config.ModeAll
		if !r.AllTraffic {
			r.SplitMode = mode
		}
		p, err := New(r, "main", open)
		if err != nil {
			t.Fatal(err)
		}
		if mode == config.ModeSelected && (len(p.Unknown) != 1 || len(p.Services) != 2) {
			t.Error(p.Unknown, p.Services)
		}
		for _, x := range rows {
			if t2, got, _ := p.Route(x.name, netip.MustParseAddr(x.ip)); got != want(x) || t2 != "" {
				t.Errorf("%s: %s %s -> %v", mode, x.name, x.ip, got)
			}
		}
	}
	check(config.ModeSelected, func(r row) bool { return r.selected })
	check(config.ModeRussian, func(r row) bool { return r.russian })
	check(config.ModeWestern, func(r row) bool { return r.western })
	check(config.ModeAll, func(r row) bool { return r.all })
}

func TestAssign(t *testing.T) {
	r := &config.Rules{
		SplitMode: config.ModeSelected, Services: []string{"youtube", "discord"}, CustomDomains: []string{"my.example", "sub.shop.de"},
		Assign: []string{"ru=ru", "ru=203.0.113.0/24", "by=by", "de=de", "de=discord", "pl=allegro.pl", "pl=a.shop.de", "main=pl", "de=my.example"},
	}
	const de, pl, ru, us = "5.9.0.1", "31.0.0.1", "77.88.55.88", "8.8.8.8"
	type row struct {
		name, ip, tunnel string
		in               bool
		rank             Rank
	}
	check := func(mode string, rows ...row) {
		t.Helper()
		r.AllTraffic = mode == config.ModeAll
		if !r.AllTraffic {
			r.SplitMode = mode
		}
		p, err := New(r, "main", func() (*base.Base, error) { return base.Open(t.TempDir()) })
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Extras) != 4 || !p.UsesBase || len(p.Extras["ru"].CIDRs) != 1 || len(p.Extras["de"].Services) != 1 {
			t.Error(p.Extras)
		}
		for _, x := range rows {
			tun, in, rank := p.Route(x.name, netip.MustParseAddr(x.ip))
			if tun != x.tunnel || in != x.in || rank != x.rank {
				t.Errorf("%s: %s %s -> %q %v %v", mode, x.name, x.ip, tun, in, rank)
			}
		}
	}
	common := []row{
		{"gosuslugi.ru", us, "ru", true, ByCountry},
		{"onliner.by", us, "by", true, ByCountry},
		{"heise.de", us, "de", true, ByCountry},
		{"wp.pl", us, "", true, ByCountry}, // страна назначена главному
		{"allegro.pl", us, "pl", true, ByRule},
		{"www.allegro.pl", us, "pl", true, ByRule},
		{"a.shop.de", us, "pl", true, ByRule},
		{"b.shop.de", us, "de", true, ByCountry},
		{"my.example", us, "de", true, ByRule}, // назначение важнее общего списка
		{"gateway.discord.gg", us, "de", true, ByRule},
		{"unknown-site.test", de, "de", true, ByCountry},
		{"unknown-site.test", pl, "", true, ByCountry},
		{"unknown-site.test", ru, "ru", true, ByCountry},
	}
	check(config.ModeSelected, append(common, row{"www.youtube.com", ru, "", true, ByRule}, row{"unknown-site.test", us, "", false, ByMode}, row{"github.com", de, "", false, ByMode})...)
	check(config.ModeAll, append(common, row{"unknown-site.test", us, "", true, ByMode}, row{"github.com", de, "", true, ByMode})...)
	check(config.ModeWestern, append(common, row{"unknown-site.test", us, "", true, ByMode})...)
	check(config.ModeRussian, append(common, row{"unknown-site.test", us, "", false, ByMode})...)
}

// TestAnyCountry: назначается любая страна, а США забирают и известные
// зарубежные сайты, если те отвечают с американских адресов.
func TestAnyCountry(t *testing.T) {
	const us, fr, de = "8.8.8.8", "194.2.0.20", "5.9.0.1"
	for _, mode := range []string{config.ModeSelected, config.ModeAll, config.ModeWestern, config.ModeRussian} {
		r := &config.Rules{SplitMode: mode, AllTraffic: mode == config.ModeAll, Assign: []string{"a=us", "f=fr"}}
		if r.AllTraffic {
			r.SplitMode = config.ModeSelected
		}
		p, err := New(r, "main", func() (*base.Base, error) { return base.Open(t.TempDir()) })
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(p.Countries, "us") || !slices.Contains(p.Countries, "fr") {
			t.Error(p.Countries)
		}
		out := p.DefaultTunnel()
		for _, x := range []struct {
			name, ip, tunnel string
			in               bool
			rank             Rank
		}{
			{"lemonde.fr", de, "f", true, ByCountry},
			{"unknown-site.test", fr, "f", true, ByCountry},
			{"usa.gov", de, "a", true, ByCountry},
			{"google.com", us, "a", true, ByCountry},
			{"google.com", fr, "", out, ByMode}, // кеш во Франции не делает Google французским
			{"google.com", "77.88.55.88", "", out, ByMode},
			{"unknown-site.test", de, "", out, ByMode},
		} {
			if tun, in, rank := p.Route(x.name, netip.MustParseAddr(x.ip)); tun != x.tunnel || in != x.in || rank != x.rank {
				t.Errorf("%s: %s %s -> %q %v %v", mode, x.name, x.ip, tun, in, rank)
			}
		}
	}
}

// TestServices: ChatGPT, Claude и Gemini — обычные сервисы, их отдельные
// правила выключаются.
func TestServices(t *testing.T) {
	r := &config.Rules{SplitMode: config.ModeSelected, Services: []string{"openai", "anthropic", "google-gemini"},
		DisabledDomains: []string{"*.intercom.io", "intercom.io", "*.claude.app", "claude.dev"}}
	p, err := New(r, "main", func() (*base.Base, error) { return base.Open(t.TempDir()) })
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"chatgpt.com": true, "ab.chatgpt.com": true, "api.openai.com": true, "cdn.oaistatic.com": true, "files.oaiusercontent.com": true, "a.oaistatsig.com": true,
		"x.livekit.cloud": true, "challenges.cloudflare.com": true, "claude.ai": true, "claude.com": true, "api.anthropic.com": true, "a.claudeusercontent.com": true,
		"a.claudemcpcontent.com": true, "gemini.google.com": true, "aistudio.google.com": true, "notebooklm.google.com": true, "ai.google.dev": true,
		"generativelanguage.googleapis.com": true, "a.clients6.google.com": true,
		"widget.intercom.io": false, "claude.app": true, "x.claude.app": false, "claude.dev": false, "x.claude.dev": true, "notclaude.dev": false,
		"www.google.com": false, "mail.google.com": false, "www.cloudflare.com": false,
	} {
		if got := p.Decide(name).Action == Tunnel; got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
