package routes

import (
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type phys struct {
	gw     map[bool]Gateway
	routes map[netip.Prefix]Gateway
	taken  map[netip.Prefix]bool // чужие маршруты
}

func (f *phys) Gateway(v6 bool) (Gateway, error) { return f.gw[v6], nil }
func (f *phys) AddVia(p netip.Prefix, g Gateway) error {
	if _, ok := f.routes[p]; ok || f.taken[p] {
		return ErrExists
	}
	f.routes[p] = g
	return nil
}
func (f *phys) DelVia(p netip.Prefix, g Gateway) error {
	if f.routes[p] == g {
		delete(f.routes, p)
	}
	return nil
}
func (f *phys) HasVia(p netip.Prefix, g Gateway) bool { return f.routes[p] == g }

func TestBypass(t *testing.T) {
	g1 := Gateway{Via: netip.MustParseAddr("192.168.1.1"), Link: "eth0"}
	g2 := Gateway{Via: netip.MustParseAddr("10.0.0.1"), Link: "wlan0"}
	server, lan := netip.MustParsePrefix("198.51.100.1/32"), netip.MustParsePrefix("192.168.0.0/16")
	site, site6 := netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("2001:db8::7")
	f := &phys{gw: map[bool]Gateway{}, routes: map[netip.Prefix]Gateway{}, taken: map[netip.Prefix]bool{lan: true}}
	j := filepath.Join(t.TempDir(), "j")
	b := NewBypass(f, j, slog.New(slog.DiscardHandler))
	now := time.Unix(1e9, 0)
	b.now = func() time.Time { return now }

	// Сети ещё нет: включение не ошибка, маршруты появятся вместе со шлюзом.
	if err := b.Enable([]netip.Prefix{server, lan}); err != nil || len(f.routes) != 0 {
		t.Fatal(err, f.routes)
	}
	if ok, err := b.Ensure([]netip.Addr{site}); err == nil || len(ok) != 0 {
		t.Fatal("прямой маршрут без шлюза")
	}
	f.gw[false] = g1
	b.Tick()
	if f.routes[server] != g1 || len(f.routes) != 2 {
		t.Fatal(f.routes)
	}
	if ok, err := b.Ensure([]netip.Addr{site, site6}); err == nil || len(ok) != 1 || ok[0] != site {
		t.Fatal(ok, err)
	}
	// Другая сеть: всё переставлено на новый шлюз.
	f.gw[false] = g2
	b.Tick()
	if f.routes[server] != g2 || f.routes[netip.PrefixFrom(site, 32)] != g2 {
		t.Fatal(f.routes)
	}
	// Кабель отключали: шлюз тот же, маршруты пропали.
	clear(f.routes)
	b.Tick()
	if len(f.routes) != 2 {
		t.Fatal(f.routes)
	}
	// Общий адрес CDN понадобился туннелю, постоянный маршрут остаётся.
	b.Release([]netip.Addr{site, server.Addr()})
	if len(f.routes) != 1 {
		t.Fatal(f.routes)
	}
	_, _ = b.Ensure([]netip.Addr{site})
	now = now.Add(bypassLifetime + time.Second)
	b.Tick()
	if len(f.routes) != 1 || b.Len() != 0 {
		t.Fatal("устаревший адрес остался", f.routes)
	}
	// Аварийное завершение: журнал знает всё, что поставлено, и не трогает чужое.
	_, _ = b.Ensure([]netip.Addr{site})
	if err := RecoverBypass(f, j); err != nil || len(f.routes) != 0 {
		t.Fatal(err, f.routes)
	}
	if _, err := os.Stat(j); !os.IsNotExist(err) {
		t.Fatal("журнал остался")
	}
	b.Disable()
	_ = b.Enable([]netip.Prefix{server})
	b.Disable()
	if _, err := os.Stat(j); len(f.routes) != 0 || !os.IsNotExist(err) {
		t.Fatal("после выключения остались следы", f.routes)
	}
}
