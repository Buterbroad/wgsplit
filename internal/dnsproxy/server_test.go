package dnsproxy

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	svc "wgsplit/internal/base"
	"wgsplit/internal/config"
	"wgsplit/internal/policy"
)

type fakeUp struct {
	answers map[uint16][]string
	calls   atomic.Int32
}

func (f *fakeUp) Addr() netip.Addr { return netip.Addr{} }
func (f *fakeUp) String() string   { return "fake" }
func (f *fakeUp) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	f.calls.Add(1)
	r := new(dns.Msg)
	r.SetReply(q)
	for _, s := range f.answers[q.Question[0].Qtype] {
		rr, err := dns.NewRR(q.Question[0].Name + " " + s)
		if err != nil {
			return nil, err
		}
		r.Answer = append(r.Answer, rr)
	}
	return r, nil
}

type fakeRouter struct {
	tunnel string
	addrs  []netip.Addr
	direct []netip.Addr
	err    error
	derr   error
}

func (f *fakeRouter) Direct(_ string, a []netip.Addr) ([]netip.Addr, error) {
	if f.derr != nil {
		return nil, f.derr
	}
	f.direct = append(f.direct, a...)
	return a, nil
}

func (f *fakeRouter) Ensure(tunnel, _ string, a []netip.Addr, _ time.Duration) error {
	f.tunnel = tunnel
	f.addrs = append(f.addrs, a...)
	return f.err
}

func setup(t *testing.T, has6 bool) (*Server, *fakeUp, *fakeUp, *fakeRouter) {
	t.Helper()
	m := mode(t, config.ModeSelected)
	ans := map[uint16][]string{
		dns.TypeA:     {"300 IN A 104.18.1.1", "300 IN A 192.168.1.1", "300 IN A 104.18.9.9"},
		dns.TypeAAAA:  {"300 IN AAAA 2606:4700::1"},
		dns.TypeHTTPS: {"300 IN HTTPS 1 . alpn=h3 ipv6hint=2606:4700::1"},
	}
	d, tu, ro := &fakeUp{answers: ans}, &fakeUp{answers: ans}, &fakeRouter{}
	s := New(Options{Direct: Group{d}, Tunnel: one(tu, has6), Router: ro,
		IsProtected: func(a netip.Addr) bool { return a == netip.MustParseAddr("104.18.9.9") },
		Log:         slog.New(slog.DiscardHandler)}, m)
	return s, d, tu, ro
}

func ask(s *Server, name string, t uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(name, t)
	return s.Handle(context.Background(), q)
}

func TestTarget(t *testing.T) {
	s, d, tu, ro := setup(t, false)
	r := ask(s, "api.openai.com.", dns.TypeA)
	if len(r.Answer) != 1 || len(ro.addrs) != 1 || ro.addrs[0].String() != "104.18.1.1" {
		t.Fatalf("частный адрес или endpoint не отброшен: %v %v", r.Answer, ro.addrs)
	}
	ask(s, "api.openai.com.", dns.TypeA)
	if tu.calls.Load() != 1 || len(ro.addrs) != 2 {
		t.Fatal("ответ из кеша обязан продлевать маршрут")
	}
	for _, ty := range []uint16{dns.TypeAAAA, dns.TypeHTTPS} {
		if r := ask(s, "api.openai.com.", ty); r.Rcode != 0 || len(r.Answer) != 0 || len(r.Ns) != 1 {
			t.Fatalf("тип %d должен дать пустой ответ: %v", ty, r)
		}
	}
	if d.calls.Load() != 0 {
		t.Fatal("целевой домен утёк к прямому DNS")
	}
	if ro.err = errors.New("x"); ask(s, "api.openai.com.", dns.TypeA).Rcode != dns.RcodeServerFailure {
		t.Fatal("адрес отдан без маршрута")
	}
}

func TestIPv6AndDirect(t *testing.T) {
	s, d, tu, ro := setup(t, true)
	if r := ask(s, "api.openai.com.", dns.TypeAAAA); len(r.Answer) != 1 || len(ro.addrs) != 1 {
		t.Fatal("AAAA должен идти в туннель", r)
	}
	n := tu.calls.Load()
	for _, ty := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS} {
		if r := ask(s, "example.com.", ty); len(r.Answer) == 0 {
			t.Fatal("обычный домен изменён")
		}
	}
	if d.calls.Load() != 3 || tu.calls.Load() != n || len(ro.addrs) != 1 {
		t.Fatal("обычный домен затронул туннель")
	}
	if ask(s, "use-application-dns.net.", dns.TypeA).Rcode != dns.RcodeNameError {
		t.Fatal("нет сигнала для Firefox")
	}
}

func TestParseUpstream(t *testing.T) {
	for _, s := range []string{"https://dns.google/dns-query#8.8.8.8", "https://1.1.1.1/dns-query", "tls://dns.quad9.net#9.9.9.9", "udp://192.168.1.1", "tcp://[fd00::1]:5353"} {
		if _, err := ParseUpstream(s); err != nil {
			t.Error(err)
		}
	}
	for _, s := range []string{"https://dns.google/dns-query", "8.8.8.8", "ftp://1.1.1.1"} {
		if _, err := ParseUpstream(s); err == nil {
			t.Error("принято", s)
		}
	}
}

func mode(t *testing.T, m string) *policy.Policy {
	t.Helper()
	p, err := policy.New(&config.Rules{SplitMode: m, AllTraffic: m == config.ModeAll, CustomDomains: []string{"*.openai.com"}}, "main",
		func() (*svc.Base, error) { return svc.Open(t.TempDir()) })
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestModes(t *testing.T) {
	const ru, us = "77.88.55.88", "8.8.8.8"
	up := func(tag string) *fakeUp {
		return &fakeUp{answers: map[uint16][]string{
			dns.TypeA:     {"300 IN A " + ru, "300 IN A " + us, "300 IN A 192.168.1.1", `300 IN TXT "` + tag + `"`},
			dns.TypeAAAA:  {"300 IN AAAA 2001:4860:4860::8888"},
			dns.TypeHTTPS: {"300 IN HTTPS 1 . alpn=h3 ipv4hint=8.8.8.8 ipv6hint=2606:4700::1"},
		}}
	}
	for _, c := range []struct {
		mode, name, via string
		tunnel, direct  []string
		aaaa            int // сколько IPv6-адресов останется без IPv6 в туннеле
	}{
		{config.ModeAll, "ya.ru.", "t", []string{ru, us}, nil, 0},
		{config.ModeWestern, "ya.ru.", "d", nil, []string{ru, us}, 1},
		{config.ModeWestern, "www.youtube.com.", "t", []string{ru, us}, nil, 0},
		{config.ModeWestern, "unknown-site.test.", "t", []string{us}, []string{ru}, 0},
		{config.ModeRussian, "ya.ru.", "t", []string{ru, us}, nil, 0},
		{config.ModeRussian, "www.youtube.com.", "d", nil, nil, 1},
		{config.ModeRussian, "unknown-site.test.", "d", []string{ru}, nil, 1},
		{config.ModeAll, "host.corp.test.", "z", nil, []string{ru, us}, 1},
	} {
		ro := &fakeRouter{}
		s := New(Options{Direct: Group{up("d")}, Tunnel: one(up("t"), false), Zones: map[string]Group{"corp.test": {up("z")}},
			Router: ro, Log: slog.New(slog.DiscardHandler)}, mode(t, c.mode))
		r := ask(s, c.name, dns.TypeA)
		if len(r.Answer) != 4 || r.Answer[3].(*dns.TXT).Txt[0] != c.via {
			t.Errorf("%s %s: %v", c.mode, c.name, r.Answer)
		}
		str := func(a []netip.Addr) (out []string) {
			for _, x := range a {
				out = append(out, x.String())
			}
			return
		}
		if !slices.Equal(str(ro.addrs), c.tunnel) || !slices.Equal(str(ro.direct), c.direct) {
			t.Errorf("%s %s: туннель %v, напрямую %v", c.mode, c.name, ro.addrs, ro.direct)
		}
		if n := len(ask(s, c.name, dns.TypeAAAA).Answer); n != c.aaaa {
			t.Errorf("%s %s: IPv6-адресов %d", c.mode, c.name, n)
		}
		ro.derr = errors.New("нет шлюза")
		want := c.aaaa
		if c.mode != config.ModeRussian {
			want = 0
		}
		if n := len(ask(s, c.name, dns.TypeAAAA).Answer); n != want {
			t.Errorf("%s %s: без прямого IPv6 адресов %d", c.mode, c.name, n)
		}
		if c.mode == config.ModeRussian && c.tunnel == nil {
			continue
		}
		for _, rr := range ask(s, c.name, dns.TypeHTTPS).Answer {
			if v := rr.(*dns.HTTPS).Value; len(v) != 1 {
				t.Errorf("%s %s: в HTTPS остались адреса: %v", c.mode, c.name, v)
			}
		}
	}
}

func one(u Upstream, has6 bool) func(string) (Link, error) {
	return func(string) (Link, error) { return Link{DNS: Group{u}, Has4: true, Has6: has6}, nil }
}

func TestExtraTunnel(t *testing.T) {
	ans := func(ip string) *fakeUp {
		return &fakeUp{answers: map[uint16][]string{dns.TypeA: {"300 IN A " + ip}, dns.TypeAAAA: {"300 IN AAAA 2001:db8::1"}}}
	}
	d, m, de := ans("1.0.0.1"), ans("1.0.0.2"), ans("1.0.0.3")
	p, err := policy.New(&config.Rules{SplitMode: config.ModeSelected, CustomDomains: []string{"main.test"}, Assign: []string{"de=de.test", "pl=pl.test"}}, "main", nil)
	if err != nil {
		t.Fatal(err)
	}
	ro := &fakeRouter{}
	s := New(Options{Direct: Group{d}, Router: ro, Log: slog.New(slog.DiscardHandler), Tunnel: func(n string) (Link, error) {
		switch n {
		case "":
			return Link{DNS: Group{m}, Has4: true}, nil
		case "de":
			return Link{DNS: Group{de}, Has4: true, Has6: true}, nil
		}
		return Link{}, errors.New("не поднят")
	}}, p)
	for _, c := range []struct{ name, tunnel, ip string }{{"main.test.", "", "1.0.0.2"}, {"www.de.test.", "de", "1.0.0.3"}} {
		ro.tunnel = "?"
		if r := ask(s, c.name, dns.TypeA); len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != c.ip || ro.tunnel != c.tunnel {
			t.Error(c.name, r, ro.tunnel)
		}
	}
	if len(ask(s, "de.test.", dns.TypeAAAA).Answer) != 1 || len(ask(s, "main.test.", dns.TypeAAAA).Answer) != 0 {
		t.Error("IPv6 должен зависеть от туннеля")
	}
	// Туннель не поднят: сайт не открывается, а не идёт напрямую.
	if r := ask(s, "pl.test.", dns.TypeA); r.Rcode != dns.RcodeServerFailure || d.calls.Load() != 0 {
		t.Error(r)
	}
}
