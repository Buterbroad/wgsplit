// Package routes ведёт таблицу адресов, направленных в туннель.
package routes

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"wgsplit/internal/i18n"
)

// OS меняет таблицу маршрутизации. Вызовы синхронны: возврат без ошибки
// означает, что ядро уже применяет маршрут.
type OS interface {
	AddRoute(netip.Prefix) error
	DelRoute(netip.Prefix) error
}

// Tunnel обновляет AllowedIPs пира и ведёт учёт трафика.
type Tunnel interface {
	AllowIP(netip.Prefix) error
	DisallowIP(netip.Prefix) error
	Track(netip.Addr)
	Untrack(netip.Addr)
	Usage(netip.Addr) (last time.Time, tx, rx uint64)
}

type entry struct {
	owners  map[string]bool // постоянные владельцы: DNS-серверы, списки, custom_cidrs
	domains map[string]bool // домены, при резолве которых получен адрес
	expires time.Time
}

type Options struct {
	MinLifetime time.Duration
	IdleTimeout time.Duration
	MaxEntries  int
}

type Manager struct {
	os  OS
	tun Tunnel
	opt Options
	log *slog.Logger
	now func() time.Time

	mu      sync.Mutex
	entries map[netip.Prefix]*entry
}

func New(os OS, tun Tunnel, opt Options, log *slog.Logger) *Manager {
	return &Manager{os: os, tun: tun, opt: opt, log: log, now: time.Now, entries: map[netip.Prefix]*entry{}}
}

func (m *Manager) get(p netip.Prefix) (*entry, error) {
	if e := m.entries[p]; e != nil {
		return e, nil
	}
	if len(m.entries) >= m.opt.MaxEntries {
		m.gc()
		if len(m.entries) >= m.opt.MaxEntries {
			return nil, i18n.New("достигнут предел routes.max_entries")
		}
	}
	if err := m.tun.AllowIP(p); err != nil {
		return nil, fmt.Errorf("AllowedIPs %s: %w", p, err)
	}
	if err := m.os.AddRoute(p); err != nil {
		if derr := m.tun.DisallowIP(p); derr != nil {
			m.log.Warn("не удалось откатить AllowedIPs", "prefix", p, "err", derr)
		}
		return nil, i18n.Errorf("маршрут %s: %w", p, err)
	}
	if p.IsSingleIP() {
		m.tun.Track(p.Addr())
	}
	e := &entry{owners: map[string]bool{}, domains: map[string]bool{}}
	m.entries[p] = e
	return e, nil
}

func (m *Manager) drop(p netip.Prefix) {
	if err := m.os.DelRoute(p); err != nil {
		// Запись остаётся: следующая очистка повторит попытку.
		m.log.Warn("не удалось удалить маршрут", "prefix", p, "err", err)
		return
	}
	if err := m.tun.DisallowIP(p); err != nil {
		m.log.Warn("не удалось обновить AllowedIPs", "prefix", p, "err", err)
	}
	if p.IsSingleIP() {
		m.tun.Untrack(p.Addr())
	}
	delete(m.entries, p)
}

// Ensure гарантирует, что к моменту возврата все адреса идут в туннель.
// DNS-ответ отдаётся приложению только после успешного Ensure.
func (m *Manager) Ensure(domain string, addrs []netip.Addr, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	exp := m.now().Add(max(ttl, m.opt.MinLifetime))
	for _, a := range addrs {
		p := netip.PrefixFrom(a, a.BitLen())
		_, had := m.entries[p]
		e, err := m.get(p)
		if err != nil {
			return err
		}
		if exp.After(e.expires) {
			e.expires = exp
		}
		e.domains[domain] = true
		if !had {
			m.log.Info("адрес направлен в туннель", "domain", domain, "ip", a)
		}
	}
	return nil
}

// SetStatic заменяет набор постоянных префиксов владельца.
func (m *Manager) SetStatic(owner string, prefixes []netip.Prefix) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	want := map[netip.Prefix]bool{}
	var errs []error
	for _, p := range prefixes {
		p = p.Masked()
		want[p] = true
		e, err := m.get(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		e.owners[owner] = true
	}
	for p, e := range m.entries {
		if e.owners[owner] && !want[p] {
			delete(e.owners, owner)
			if len(e.owners) == 0 && len(e.domains) == 0 {
				m.drop(p)
			}
		}
	}
	return errors.Join(errs...)
}

// Shrink заранее убирает префиксы владельца, которых нет в новом наборе: их
// может ждать другой туннель, а маршрут на префикс бывает только один.
func (m *Manager) Shrink(owner string, prefixes []netip.Prefix) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for p, e := range m.entries {
		if e.owners[owner] && !slices.Contains(prefixes, p) {
			delete(e.owners, owner)
			if len(e.owners) == 0 && len(e.domains) == 0 {
				m.drop(p)
			}
		}
	}
}

// Domains — сайты, из-за которых адрес в туннеле. static: адрес нужен постоянно.
func (m *Manager) Domains(a netip.Addr) (domains []string, static bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[netip.PrefixFrom(a, a.BitLen())]
	if e == nil {
		return nil, false
	}
	return keys(e.domains), len(e.owners) > 0
}

// Release отдаёт адрес другому туннелю.
func (m *Manager) Release(a netip.Addr) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := netip.PrefixFrom(a, a.BitLen())
	if e := m.entries[p]; e != nil {
		clear(e.domains)
		if len(e.owners) == 0 {
			m.drop(p)
		}
	}
}

// Has: адрес направлен в туннель отдельным маршрутом.
func (m *Manager) Has(a netip.Addr) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.entries[netip.PrefixFrom(a, a.BitLen())] != nil
}

// Moved — адрес, который по новым правилам должен идти в другой туннель.
type Moved struct {
	Domain string
	Addr   netip.Addr
	TTL    time.Duration
}

// Reconcile убирает маршруты, которые новым правилам не нужны. here: домен
// остаётся в этом туннеле, in: идёт хоть в какой-то. Общий адрес остаётся,
// пока он нужен здесь хотя бы одному домену.
func (m *Manager) Reconcile(match func(string, netip.Addr) (here, in bool)) (moved []Moved) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for p, e := range m.entries {
		stay := false
		for d := range e.domains {
			here, in := match(d, p.Addr())
			if !in {
				delete(e.domains, d)
			}
			stay = stay || here
		}
		if !stay {
			for d := range e.domains {
				moved = append(moved, Moved{d, p.Addr(), e.expires.Sub(m.now())})
			}
			clear(e.domains)
		}
		if len(e.domains) == 0 && len(e.owners) == 0 {
			m.drop(p)
		}
	}
	return moved
}

func (m *Manager) GC() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gc()
}

func (m *Manager) gc() {
	now := m.now()
	for p, e := range m.entries {
		if len(e.domains) == 0 || now.Before(e.expires) {
			continue
		}
		if last, _, _ := m.tun.Usage(p.Addr()); now.Sub(last) < m.opt.IdleTimeout {
			continue
		}
		clear(e.domains)
		if len(e.owners) == 0 {
			m.drop(p)
			m.log.Info("устаревший маршрут удалён", "ip", p.Addr())
		}
	}
}

type Info struct {
	Tunnel   string       `json:"tunnel"` // профиль
	Prefix   netip.Prefix `json:"prefix"`
	Domains  []string     `json:"domains,omitempty"`
	Owners   []string     `json:"owners,omitempty"`
	Expires  time.Time    `json:"expires"`
	LastSeen time.Time    `json:"last_seen"`
	TxBytes  uint64       `json:"tx_bytes"`
	RxBytes  uint64       `json:"rx_bytes"`
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func (m *Manager) List() []Info {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Info, 0, len(m.entries))
	for p, e := range m.entries {
		last, tx, rx := m.tun.Usage(p.Addr())
		out = append(out, Info{"", p, keys(e.domains), keys(e.owners), e.expires, last, tx, rx})
	}
	slices.SortFunc(out, func(a, b Info) int { return a.Prefix.Addr().Compare(b.Prefix.Addr()) })
	return out
}
