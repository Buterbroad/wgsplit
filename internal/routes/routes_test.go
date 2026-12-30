package routes

import (
	"errors"
	"log/slog"
	"net/netip"
	"testing"
	"time"
)

type fake struct {
	routes, allowed map[netip.Prefix]bool
	last            time.Time
	fail            bool
}

func (f *fake) AddRoute(p netip.Prefix) error {
	if f.fail {
		return errors.New("отказ")
	}
	f.routes[p] = true
	return nil
}
func (f *fake) DelRoute(p netip.Prefix) error   { delete(f.routes, p); return nil }
func (f *fake) AllowIP(p netip.Prefix) error    { f.allowed[p] = true; return nil }
func (f *fake) DisallowIP(p netip.Prefix) error { delete(f.allowed, p); return nil }
func (f *fake) Track(netip.Addr)                {}
func (f *fake) Untrack(netip.Addr)              {}
func (f *fake) Usage(netip.Addr) (time.Time, uint64, uint64) {
	return f.last, 0, 0
}

func setup() (*Manager, *fake, *time.Time) {
	f := &fake{routes: map[netip.Prefix]bool{}, allowed: map[netip.Prefix]bool{}}
	m := New(f, f, Options{10 * time.Minute, 5 * time.Minute, 3}, slog.New(slog.DiscardHandler))
	now := time.Unix(1e9, 0)
	m.now = func() time.Time { return now }
	return m, f, &now
}

var ip = netip.MustParseAddr("192.0.2.1")

func TestLifetime(t *testing.T) {
	m, f, now := setup()
	if err := m.Ensure("a.com", []netip.Addr{ip}, time.Minute); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(9 * time.Minute)
	m.GC()
	if len(f.routes) != 1 {
		t.Fatal("удалён раньше min_lifetime")
	}
	*now = now.Add(2 * time.Minute)
	f.last = now.Add(-time.Minute)
	m.GC()
	if len(f.routes) != 1 {
		t.Fatal("удалён при активном соединении")
	}
	*now = now.Add(5 * time.Minute)
	m.GC()
	if len(f.routes) != 0 || len(f.allowed) != 0 {
		t.Fatal("не удалён")
	}
}

func TestSharedAndStatic(t *testing.T) {
	m, f, _ := setup()
	_ = m.Ensure("a.com", []netip.Addr{ip}, 0)
	_ = m.Ensure("b.com", []netip.Addr{ip}, 0)
	m.Reconcile(func(d string, _ netip.Addr) (bool, bool) { return d == "b.com", d == "b.com" })
	if len(f.routes) != 1 {
		t.Fatal("общий IP удалён, хотя нужен b.com")
	}
	_ = m.SetStatic("x", []netip.Prefix{netip.PrefixFrom(ip, 32)})
	m.Reconcile(func(string, netip.Addr) (bool, bool) { return false, false })
	if len(f.routes) != 1 {
		t.Fatal("удалён постоянный маршрут")
	}
	_ = m.SetStatic("x", nil)
	if len(f.routes) != 0 {
		t.Fatal("маршрут остался")
	}
}

func TestFailClosed(t *testing.T) {
	m, f, _ := setup()
	f.fail = true
	if m.Ensure("a.com", []netip.Addr{ip}, 0) == nil || len(f.allowed) != 0 {
		t.Fatal("ошибка скрыта или AllowedIPs не откатан")
	}
	f.fail = false
	a := ip
	for range 3 {
		if err := m.Ensure("a.com", []netip.Addr{a}, 0); err != nil {
			t.Fatal(err)
		}
		a = a.Next()
	}
	if m.Ensure("a.com", []netip.Addr{a}, 0) == nil {
		t.Fatal("предел не сработал")
	}
}

func TestMove(t *testing.T) {
	m, f, _ := setup()
	_ = m.Ensure("a.com", []netip.Addr{ip}, time.Minute)
	_ = m.Ensure("b.com", []netip.Addr{ip}, time.Minute)
	// a.com теперь идёт в другой туннель, b.com остаётся: адрес держит он.
	got := m.Reconcile(func(d string, _ netip.Addr) (bool, bool) { return d == "b.com", true })
	if len(got) != 0 || len(f.routes) != 1 {
		t.Fatal(got, f.routes)
	}
	got = m.Reconcile(func(string, netip.Addr) (bool, bool) { return false, true })
	if len(got) != 2 || got[0].Addr != ip || len(f.routes) != 0 {
		t.Fatal(got, f.routes)
	}
	_ = m.Ensure("a.com", []netip.Addr{ip}, 0)
	if m.Release(ip); len(f.routes) != 0 || m.Has(ip) {
		t.Fatal("адрес не освобождён")
	}
}
