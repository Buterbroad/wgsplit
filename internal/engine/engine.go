// Package engine связывает туннель, маршруты и DNS в одно целое.
package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"wgsplit/internal/base"
	"wgsplit/internal/config"
	"wgsplit/internal/dnsproxy"
	"wgsplit/internal/i18n"
	"wgsplit/internal/osdns"
	"wgsplit/internal/policy"
	"wgsplit/internal/routes"
	"wgsplit/internal/tunnel"
	"wgsplit/internal/wgconf"
)

const staleHandshake = 180 * time.Second

type Engine struct {
	state   string
	log     *slog.Logger
	started time.Time
	load    Loader
	ctx     context.Context

	dns    *dnsproxy.Server
	osdns  *osdns.Switch
	direct dnsproxy.Group
	spare  dnsproxy.Group // DNS для дополнительных туннелей

	zones  map[string]dnsproxy.Group
	bypass *routes.Bypass

	reloadMu sync.Mutex // одна смена правил за раз
	applyMu  sync.Mutex // порядок переключения маршрутов
	pathMu   sync.Mutex // выбор пути для адреса

	mu     sync.Mutex // всё, что ниже, и адреса серверов в link
	main   *link
	extras map[string]*link
	broken map[string]error         // дополнительные туннели, которые не поднялись
	lost   map[string][]routes.Info // адреса упавших туннелей до их возвращения
	rules  *config.Rules
	policy *policy.Policy
	lists  map[string]bool // активные prefix_urls

	refresh chan struct{}
	retry   chan struct{}
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// Loader читает конфиг другого профиля для дополнительного туннеля.
type Loader func(profile string) (*wgconf.Config, error)

// Start поднимает всё в порядке, при котором ни один шаг не оставляет утечки:
// туннель, постоянные маршруты, DNS-прокси и только затем системный DNS.
func Start(rules *config.Rules, profile string, conf *wgconf.Config, load Loader, stateDir string, log *slog.Logger) (_ *Engine, err error) {
	if err := osdns.Recover(stateDir); err != nil {
		log.Warn("не удалось снять прежнюю настройку DNS", "err", err)
	}
	if err := Recover(stateDir); err != nil {
		log.Warn("не удалось убрать прежние прямые маршруты", "err", err)
	}
	for _, w := range conf.Warnings {
		log.Warn(w)
	}
	pol, err := policy.New(rules, profile, func() (*base.Base, error) { return base.Open(stateDir) })
	if err != nil {
		return nil, err
	}
	direct, err := dnsproxy.ParseGroup(rules.DNS.DirectUpstreams)
	if err != nil {
		return nil, err
	}
	viaTunnel, err := dnsproxy.ParseGroup(rules.DNS.TunnelUpstreams)
	if err != nil {
		return nil, err
	}
	zones := map[string]dnsproxy.Group{}
	reserved := slices.Clone(direct)
	for z, list := range rules.DNS.ForwardZones {
		g, err := dnsproxy.ParseGroup(list)
		if err != nil {
			return nil, err
		}
		zones[strings.ToLower(strings.Trim(strings.TrimPrefix(z, "*"), "."))] = g
		reserved = append(reserved, g...)
	}
	for _, t := range viaTunnel {
		if hasAddr(reserved, t.Addr()) {
			return nil, i18n.Errorf("DNS-сервер %s указан и в tunnel_upstreams, и среди прямых: маршрут на него может быть только один", t.Addr())
		}
	}
	var spare dnsproxy.Group
	if len(rules.DNS.ExtraUpstreams) > 0 {
		if spare, err = dnsproxy.ParseGroup(rules.DNS.ExtraUpstreams); err != nil {
			return nil, err
		}
	}
	reserved = append(reserved, viaTunnel...)
	spare = slices.DeleteFunc(spare, func(u dnsproxy.Upstream) bool { return hasAddr(reserved, u.Addr()) })

	e := &Engine{
		state: stateDir, log: log, started: time.Now(), load: load, direct: direct, spare: spare, zones: zones,
		extras: map[string]*link{}, broken: map[string]error{}, lost: map[string][]routes.Info{},
		rules: rules, lists: map[string]bool{}, refresh: make(chan struct{}, 1), retry: make(chan struct{}, 1),
	}
	e.ctx, e.cancel = context.WithCancel(context.Background())
	defer func() {
		if err != nil {
			e.Stop()
		}
	}()

	l, err := e.open(profile, rules.Interface, conf, log)
	if err != nil {
		return nil, err
	}
	e.main = l
	e.guard()
	if err = l.tun.Up(); err != nil {
		return nil, err
	}
	l.routes = routes.New(l.nic, l.tun, routeOptions(rules), log)
	e.bypass = routes.NewBypass(l.nic, filepath.Join(stateDir, bypassFile), log)

	var dnsRoutes []netip.Prefix
	for _, u := range viaTunnel {
		if a := u.Addr(); l.family(a) {
			dnsRoutes = append(dnsRoutes, netip.PrefixFrom(a, a.BitLen()))
			l.dns = append(l.dns, u)
		}
	}
	if len(l.dns) == 0 {
		return nil, i18n.New("ни один из tunnel_upstreams не доступен через адреса туннеля")
	}
	if err = l.routes.SetStatic("dns", dnsRoutes); err != nil {
		return nil, err
	}
	if err = e.apply(rules, pol); err != nil {
		return nil, err
	}

	e.dns = dnsproxy.New(dnsproxy.Options{
		Listen: rules.DNS.Listen, Direct: direct, Tunnel: e.dnsLink, Zones: zones, Router: router{e}, IsProtected: e.isEndpoint, Log: log,
	}, pol)
	if err = e.dns.Start(); err != nil {
		return nil, err
	}
	if e.osdns, err = osdns.Apply(l.tun.Name(), netip.MustParseAddrPort(rules.DNS.Listen), stateDir); err != nil {
		return nil, i18n.Errorf("системный DNS: %w", err)
	}
	e.wg.Add(4)
	go e.watchNetwork(e.ctx)
	go e.updateBase(e.ctx)
	go e.maintain(e.ctx)
	go e.updateLists(e.ctx)
	log.Info("туннель запущен", "profile", profile, "interface", l.tun.Name(), "ipv4", l.nic.Has4, "ipv6", l.nic.Has6, "mode", pol.Mode, "rules", pol.Count)
	return e, nil
}

func routeOptions(r *config.Rules) routes.Options {
	return routes.Options{MinLifetime: r.Routes.MinLifetime, IdleTimeout: r.Routes.IdleTimeout, MaxEntries: r.Routes.MaxEntries}
}

// Stop возвращает системный DNS, а затем убирает интерфейсы вместе с маршрутами.
func (e *Engine) Stop() {
	e.cancel()
	if e.osdns != nil {
		if err := e.osdns.Restore(); err != nil {
			e.log.Error("не удалось вернуть системный DNS, выполните wgsplit recover", "err", err)
		}
	}
	e.wg.Wait()
	if e.dns != nil {
		e.dns.Stop()
	}
	e.mu.Lock()
	extras := e.extras
	e.extras = map[string]*link{}
	e.mu.Unlock()
	for _, l := range extras {
		l.tun.Close()
	}
	if e.main == nil {
		return
	}
	e.main.tun.Close()
	if e.bypass != nil {
		// После туннеля: иначе прямой трафик на миг ушёл бы в него.
		e.bypass.Disable()
	}
	e.log.Info("туннель остановлен", "profile", e.main.name)
}

// Done закрывается, если WireGuard остановился сам, например при удалении интерфейса.
func (e *Engine) Done() <-chan struct{} { return e.main.tun.Done() }

func (e *Engine) isEndpoint(a netip.Addr) bool { return slices.Contains(e.servers(), a) }

func (e *Engine) resolveEndpoint(ctx context.Context, hostport string, system bool) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return netip.AddrPort{}, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ips, err := e.direct.Lookup(ctx, host)
	if err != nil && system {
		// До переключения системного DNS можно спросить и у него: имя сервера
		// бывает известно только внутри локальной сети.
		var serr error
		if ips, serr = net.DefaultResolver.LookupNetIP(ctx, "ip", host); serr != nil {
			return netip.AddrPort{}, errors.Join(err, serr)
		}
	} else if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(ips[0].Unmap(), uint16(n)), nil
}

// safe отбрасывает подсети, маршрут на которые замкнул бы туннель сам на себя.
func (e *Engine) safe(l *link, prefixes []netip.Prefix, source string) []netip.Prefix {
	var out []netip.Prefix
	servers := e.servers()
	for _, u := range e.direct {
		servers = append(servers, u.Addr())
	}
	for _, p := range prefixes {
		if !l.family(p.Addr()) || slices.ContainsFunc(servers, p.Contains) {
			e.log.Warn("подсеть пропущена: нет такого семейства адресов в туннеле либо она содержит сервер WireGuard или прямой DNS", "prefix", p, "source", source, "tunnel", l.name)
			continue
		}
		out = append(out, p)
	}
	return out
}

func (e *Engine) maintain(ctx context.Context) {
	defer e.wg.Done()
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for _, l := range e.links() {
				l.routes.GC()
			}
			if err := e.osdns.Refresh(); err != nil {
				e.log.Warn("системный DNS не обновлён", "err", err)
			}
			for _, l := range e.links() {
				e.refreshEndpoints(ctx, l)
			}
			e.revive()
		case <-e.retry:
			e.revive()
		}
	}
}

// refreshEndpoints заново резолвит имя сервера, когда рукопожатий давно нет:
// у сервера с DDNS мог смениться адрес.
func (e *Engine) refreshEndpoints(ctx context.Context, l *link) {
	peers, err := l.tun.Peers()
	if err != nil {
		return
	}
	for _, s := range peers {
		if time.Since(s.LastHandshake) < staleHandshake {
			continue
		}
		for _, p := range l.conf.Peers {
			host, _, _ := net.SplitHostPort(p.Endpoint)
			if _, err := netip.ParseAddr(host); p.PublicKey != s.PublicKey || host == "" || err == nil {
				continue
			}
			ep, err := e.resolveEndpoint(ctx, p.Endpoint, false)
			if err != nil {
				continue
			}
			e.mu.Lock()
			changed := l.endpoints[p.PublicKey] != ep
			l.endpoints[p.PublicKey] = ep
			e.mu.Unlock()
			if !changed {
				continue
			}
			e.guard()
			e.mu.Lock()
			r, pol := e.rules, e.policy
			e.mu.Unlock()
			if pol.DefaultTunnel() {
				if static, err := e.bypassStatic(r, pol); err == nil {
					err = e.bypass.Enable(static)
					if err != nil {
						e.log.Warn("прямой маршрут к серверу не поставлен", "err", err)
					}
				}
			}
			if err := l.tun.SetEndpoint(p.PublicKey, ep); err != nil {
				e.log.Warn("не удалось сменить endpoint", "err", err)
			} else {
				e.log.Info("адрес сервера обновлён", "endpoint", ep, "tunnel", l.name)
			}
		}
	}
}

func (e *Engine) listCache(url string) string {
	return filepath.Join(e.state, fmt.Sprintf("list-%x", sha256.Sum256([]byte(url)))[:len("list-")+16])
}

func (e *Engine) applyList(url string, b []byte) (int, error) {
	p, err := parsePrefixList(b)
	if err != nil {
		return 0, err
	}
	e.mu.Lock()
	pol := e.policy
	e.mu.Unlock()
	p = e.safe(e.main, e.without(p, pol), url)
	return len(p), e.main.routes.SetStatic(url, p)
}

// updateLists сразу применяет сохранённые списки, затем обновляет их раз в сутки.
func (e *Engine) updateLists(ctx context.Context) {
	defer e.wg.Done()
	for {
		e.mu.Lock()
		urls := e.rules.PrefixURLs()
		var gone []string
		for u := range e.lists {
			if !slices.Contains(urls, u) {
				gone = append(gone, u)
				delete(e.lists, u)
			}
		}
		var fresh []string
		for _, u := range urls {
			if !e.lists[u] {
				fresh = append(fresh, u)
				e.lists[u] = true
			}
		}
		e.mu.Unlock()
		for _, u := range gone {
			_ = e.main.routes.SetStatic(u, nil)
		}
		for _, u := range fresh {
			if b, err := os.ReadFile(e.listCache(u)); err == nil {
				if _, err := e.applyList(u, b); err != nil {
					e.log.Warn("сохранённый список не применён", "url", u, "err", err)
				}
			}
		}
		wait := 24 * time.Hour
		for _, u := range urls {
			b, err := e.fetch(ctx, u, 4<<20)
			if ctx.Err() != nil {
				return
			}
			n := 0
			if err == nil {
				n, err = e.applyList(u, b)
			}
			if err == nil {
				err = config.WriteAtomic(e.listCache(u), b, 0o600)
			}
			if err != nil {
				wait = 5 * time.Minute
				e.log.Warn("список подсетей не обновлён, повтор через 5 минут", "url", u, "err", err)
				continue
			}
			e.log.Info("список подсетей обновлён", "url", u, "prefixes", n)
		}
		if err := e.updateServiceLists(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			wait = 5 * time.Minute
			e.log.Warn("список подсетей не обновлён, повтор через 5 минут", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-e.refresh:
		case <-time.After(wait):
		}
	}
}

// updateServiceLists скачивает подсети, которые публикуют сами сервисы. В
// туннель, которому отдан сервис, их направляет statics.
func (e *Engine) updateServiceLists(ctx context.Context) error {
	e.mu.Lock()
	p := e.policy
	e.mu.Unlock()
	ids := slices.Clone(p.Services)
	for _, x := range p.Extras {
		ids = append(ids, x.Services...)
	}
	changed := false
	for _, id := range ids {
		for _, u := range base.Lists(id) {
			b, err := e.fetch(ctx, u, 4<<20)
			if err != nil {
				return err
			}
			list, err := parsePrefixList(b)
			if err != nil {
				return err
			}
			if was, err := os.ReadFile(e.listCache(u)); err == nil && bytes.Equal(was, b) {
				continue
			}
			if err := config.WriteAtomic(e.listCache(u), b, 0o600); err != nil {
				return err
			}
			changed = true
			e.log.Info("список подсетей обновлён", "url", u, "prefixes", len(list))
		}
	}
	if !changed {
		return nil
	}
	return e.rebuild()
}

type Status struct {
	Profile   string              `json:"profile"`
	Protocol  string              `json:"protocol"`
	Interface string              `json:"interface"`
	Started   time.Time           `json:"started"`
	IPv4      bool                `json:"ipv4"`
	IPv6      bool                `json:"ipv6"`
	Addresses []netip.Addr        `json:"addresses"`
	DNSListen string              `json:"dns_listen"`
	Rules     int                 `json:"rules"`
	Mode      string              `json:"mode"`
	Direct    int                 `json:"direct"` // адреса, идущие мимо туннеля отдельным маршрутом
	Peers     []tunnel.PeerStatus `json:"peers"`
	DNS       dnsproxy.Counters   `json:"dns"`
	Routes    []routes.Info       `json:"routes"`
	Extras    []Extra             `json:"extras"`
}

// Extra — состояние дополнительного туннеля. Error заполнено, если он не поднят.
type Extra struct {
	Profile   string              `json:"profile"`
	Protocol  string              `json:"protocol"`
	Interface string              `json:"interface"`
	Started   time.Time           `json:"started"`
	IPv4      bool                `json:"ipv4"`
	IPv6      bool                `json:"ipv6"`
	Addresses []netip.Addr        `json:"addresses"`
	Targets   []string            `json:"targets"`
	DNS       string              `json:"dns"`
	Peers     []tunnel.PeerStatus `json:"peers"`
	Error     string              `json:"error"`
}

func (l *link) info() []routes.Info {
	list := l.routes.List()
	for i := range list {
		list[i].Tunnel = l.name
	}
	return list
}

func (e *Engine) Status() (Status, error) {
	m := e.main
	peers, err := m.tun.Peers()
	e.mu.Lock()
	r, p := e.rules, e.policy
	broken := maps.Clone(e.broken)
	e.mu.Unlock()
	st := Status{
		Mode: p.Mode, Direct: e.bypass.Len(),
		Profile: m.name, Protocol: m.conf.Protocol(), Interface: m.tun.Name(), Started: e.started, IPv4: m.nic.Has4, IPv6: m.nic.Has6,
		Addresses: m.local, DNSListen: r.DNS.Listen, Rules: p.Count, Peers: peers, DNS: e.dns.Counters(), Routes: m.info(), Extras: []Extra{},
	}
	for _, name := range slices.Sorted(maps.Keys(p.Extras)) {
		x := Extra{Profile: name, Targets: p.Extras[name].Targets, Peers: []tunnel.PeerStatus{}, Addresses: []netip.Addr{}}
		if l := e.link(name); l != nil {
			x.Protocol, x.Interface, x.Started = l.conf.Protocol(), l.tun.Name(), l.started
			x.IPv4, x.IPv6, x.Addresses, x.DNS = l.nic.Has4, l.nic.Has6, l.local, l.dns[0].String()
			if ps, err := l.tun.Peers(); err == nil {
				x.Peers = ps
			}
			st.Routes = append(st.Routes, l.info()...)
		} else if err := broken[name]; err != nil {
			x.Error = err.Error()
		} else {
			x.Error = i18n.T("запускается")
		}
		st.Extras = append(st.Extras, x)
	}
	return st, err
}
