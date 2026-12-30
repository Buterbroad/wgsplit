package engine

import (
	"cmp"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"wgsplit/internal/base"
	"wgsplit/internal/config"
	"wgsplit/internal/dnsproxy"
	"wgsplit/internal/i18n"
	"wgsplit/internal/netcfg"
	"wgsplit/internal/policy"
	"wgsplit/internal/routes"
	"wgsplit/internal/tunnel"
	"wgsplit/internal/wgconf"
)

// link — один туннель: главный или дополнительный.
type link struct {
	name      string // профиль
	conf      *wgconf.Config
	tun       *tunnel.Tunnel
	nic       *netcfg.Interface
	routes    *routes.Manager
	dns       dnsproxy.Group
	local     []netip.Addr              // адреса интерфейса
	endpoints map[string]netip.AddrPort // ключ пира -> адрес; под Engine.mu
	started   time.Time
}

func (l *link) family(a netip.Addr) bool {
	if a.Is4() {
		return l.nic.Has4
	}
	return l.nic.Has6
}

func hasAddr(g dnsproxy.Group, a netip.Addr) bool {
	return slices.ContainsFunc(g, func(u dnsproxy.Upstream) bool { return u.Addr() == a })
}

// links — поднятые туннели, главный первым.
func (e *Engine) links() []*link {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []*link
	if e.main != nil {
		out = append(out, e.main)
	}
	for _, n := range slices.Sorted(maps.Keys(e.extras)) {
		out = append(out, e.extras[n])
	}
	return out
}

// link находит туннель по имени из политики; пустое имя — главный.
func (e *Engine) link(name string) *link {
	e.mu.Lock()
	defer e.mu.Unlock()
	if name == "" {
		return e.main
	}
	return e.extras[name]
}

func (e *Engine) dnsLink(name string) (dnsproxy.Link, error) {
	l := e.link(name)
	if l == nil {
		return dnsproxy.Link{}, i18n.Errorf("туннель %s не поднят", name)
	}
	return dnsproxy.Link{DNS: l.dns, Has4: l.nic.Has4, Has6: l.nic.Has6}, nil
}

// servers — адреса всех серверов WireGuard. Ни один туннель не должен везти
// пакеты к ним.
func (e *Engine) servers() (out []netip.Addr) {
	for _, l := range e.links() {
		e.mu.Lock()
		for _, ep := range l.endpoints {
			out = append(out, ep.Addr())
		}
		e.mu.Unlock()
	}
	return out
}

func (e *Engine) guard() {
	a := e.servers()
	for _, l := range e.links() {
		l.tun.Guard(a)
	}
}

// localAddr даёт интерфейсу свой адрес, если такой же уже занят другим
// туннелем: ОС не назначает одинаковый адрес двум интерфейсам.
func localAddr(want netip.Addr, taken []netip.Addr) netip.Addr {
	for i := 1; slices.Contains(taken, want); i++ {
		if want.Is4() {
			want = netip.AddrFrom4([4]byte{198, 19, 51, byte(i)})
		} else {
			want = netip.MustParseAddr(fmt.Sprintf("fd57:6773:706c::%x", i))
		}
	}
	return want
}

// open создаёт туннель и его интерфейс, но не включает.
func (e *Engine) open(name, ifname string, conf *wgconf.Config, log *slog.Logger) (_ *link, err error) {
	l := &link{name: name, conf: conf, endpoints: map[string]netip.AddrPort{}, started: time.Now()}
	if l.tun, err = tunnel.Create(netcfg.TunName(ifname), conf, log, func(hp string) (netip.AddrPort, error) {
		return e.resolveEndpoint(e.ctx, hp, e.osdns == nil)
	}); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			l.tun.Close()
		}
	}()
	peers, err := l.tun.Peers()
	if err != nil {
		return nil, err
	}
	for _, s := range peers {
		if ap, perr := netip.ParseAddrPort(s.Endpoint); perr == nil {
			l.endpoints[s.PublicKey] = ap
		}
	}
	var taken []netip.Addr
	for _, o := range e.links() {
		taken = append(taken, o.local...)
	}
	for _, a := range conf.Addresses {
		local := localAddr(a, taken)
		if local != a {
			l.tun.Alias(local, a)
			log.Info("адрес уже занят другим туннелем, интерфейс получит другой", "addr", a, "local", local)
		}
		l.local, taken = append(l.local, local), append(taken, local)
	}
	if l.nic, err = netcfg.Configure(l.tun.Raw(), l.tun.Name(), conf.MTU, l.local, log); err != nil {
		return nil, i18n.Errorf("настройка интерфейса: %w", err)
	}
	return l, nil
}

// freeName подбирает имя интерфейса: wgsplit0 -> wgsplit1, wgsplit2…
func (e *Engine) freeName(main string) string {
	prefix := strings.TrimRight(main, "0123456789")
	prefix = prefix[:min(len(prefix), 12)]
	for i := 1; ; i++ {
		n := fmt.Sprintf("%s%d", prefix, i)
		if _, err := net.InterfaceByName(n); err != nil && n != main {
			return n
		}
	}
}

// prepare создаёт недостающие дополнительные туннели. Сбой одного не мешает
// остальным: maintain повторит попытку.
func (e *Engine) prepare(r *config.Rules, p *policy.Policy) (fresh []*link) {
	for _, name := range slices.Sorted(maps.Keys(p.Extras)) {
		l, err := e.prepareOne(r, name)
		e.settle(name, err)
		if l != nil {
			e.mu.Lock()
			e.extras[name] = l
			e.mu.Unlock()
			fresh = append(fresh, l)
		}
	}
	return fresh
}

func (e *Engine) prepareOne(r *config.Rules, name string) (*link, error) {
	have := e.link(name)
	conf, err := e.load(name)
	if err != nil {
		if have != nil {
			return nil, nil // файл пропал или испорчен, но туннель работает
		}
		return nil, err
	}
	if have != nil {
		if reflect.DeepEqual(have.conf, conf) {
			return nil, nil
		}
		e.close(have)
	}
	log := e.log.With("tunnel", name)
	for _, w := range conf.Warnings {
		log.Warn(w)
	}
	l, err := e.open(name, e.freeName(r.Interface), conf, log)
	if err != nil {
		return nil, err
	}
	busy := e.links()
	for _, u := range e.spare {
		if l.family(u.Addr()) && !slices.ContainsFunc(busy, func(o *link) bool { return hasAddr(o.dns, u.Addr()) }) {
			l.dns = dnsproxy.Group{u}
			break
		}
	}
	if l.dns == nil {
		l.tun.Close()
		return nil, i18n.New("для туннеля не хватило DNS-сервера: добавьте ещё один в dns.extra_upstreams")
	}
	l.routes = routes.New(l.nic, l.tun, routeOptions(r), log)
	return l, nil
}

// settle запоминает состояние дополнительного туннеля и пишет в журнал о переменах.
func (e *Engine) settle(name string, err error) {
	e.mu.Lock()
	was := e.broken[name]
	if err == nil {
		delete(e.broken, name)
	} else {
		e.broken[name] = err
	}
	e.mu.Unlock()
	if err != nil && (was == nil || was.Error() != err.Error()) {
		e.log.Warn("дополнительный туннель не поднят, повтор каждые 30 секунд", "tunnel", name, "err", err)
	}
}

// raise включает подготовленный туннель и возвращает ему адреса, если он падал.
func (e *Engine) raise(l *link) {
	a := l.dns[0].Addr()
	e.yield(l, a)
	err := l.tun.Up()
	if err == nil {
		err = l.routes.SetStatic("dns", []netip.Prefix{netip.PrefixFrom(a, a.BitLen())})
	}
	if err != nil {
		e.close(l)
		e.settle(l.name, err)
		return
	}
	e.mu.Lock()
	lost := e.lost[l.name]
	delete(e.lost, l.name)
	e.mu.Unlock()
	e.pathMu.Lock()
	for _, i := range lost {
		for _, d := range i.Domains {
			if err := l.routes.Ensure(d, []netip.Addr{i.Prefix.Addr()}, time.Until(i.Expires)); err != nil {
				e.log.Debug("адрес не возвращён в туннель", "ip", i.Prefix, "err", err)
			}
		}
	}
	e.pathMu.Unlock()
	go e.watch(l)
	e.log.Info("дополнительный туннель запущен", "profile", l.name, "interface", l.tun.Name(), "ipv4", l.nic.Has4, "ipv6", l.nic.Has6, "dns", l.dns[0])
}

// yield освобождает адрес у остальных туннелей перед постоянным маршрутом.
func (e *Engine) yield(l *link, a netip.Addr) {
	for _, o := range e.links() {
		if o != l && o.routes != nil {
			o.routes.Release(a)
		}
	}
}

// watch замечает, что интерфейс дополнительного туннеля исчез, и поднимает его снова.
func (e *Engine) watch(l *link) {
	<-l.tun.Done()
	e.mu.Lock()
	mine := e.extras[l.name] == l
	if mine {
		delete(e.extras, l.name)
		e.lost[l.name] = l.routes.List()
	}
	e.mu.Unlock()
	if !mine {
		return // закрыт штатно
	}
	e.settle(l.name, i18n.New("интерфейс туннеля исчез"))
	select {
	case e.retry <- struct{}{}:
	default:
	}
}

func (e *Engine) close(l *link) {
	e.pathMu.Lock()
	e.mu.Lock()
	if e.extras[l.name] == l {
		delete(e.extras, l.name)
	}
	e.mu.Unlock()
	e.pathMu.Unlock()
	l.tun.Close()
	e.log.Info("дополнительный туннель остановлен", "profile", l.name)
}

// retire закрывает туннели, которым больше ничего не назначено.
func (e *Engine) retire(p *policy.Policy) (closed bool) {
	for _, l := range e.links()[1:] {
		if p.Extras[l.name] == nil {
			e.close(l)
			closed = true
		}
	}
	e.mu.Lock()
	for n := range e.broken {
		if p.Extras[n] == nil {
			delete(e.broken, n)
		}
	}
	for n := range e.lost {
		if p.Extras[n] == nil {
			delete(e.lost, n)
		}
	}
	e.mu.Unlock()
	if closed {
		e.guard()
	}
	return closed
}

// revive поднимает дополнительные туннели, которых не хватает.
func (e *Engine) revive() {
	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()
	e.mu.Lock()
	r, p, n := e.rules, e.policy, len(e.extras)
	e.mu.Unlock()
	if n == len(p.Extras) || e.ctx.Err() != nil {
		return
	}
	if err := e.apply(r, p); err != nil {
		e.log.Warn("дополнительные туннели не подняты", "err", err)
	}
}

type static struct {
	owner    string
	prefixes []netip.Prefix
}

// without убирает подсети, отданные дополнительным туннелям.
func (e *Engine) without(list []netip.Prefix, p *policy.Policy) []netip.Prefix {
	var given []netip.Prefix
	for _, x := range p.Extras {
		given = append(given, x.CIDRs...)
	}
	return slices.DeleteFunc(slices.Clone(list), func(n netip.Prefix) bool { return slices.Contains(given, n) })
}

func (e *Engine) statics(l *link, r *config.Rules, p *policy.Policy) ([]static, error) {
	services, custom := p.Services, p.CIDRs
	var allowed []netip.Prefix
	if l == e.main {
		cidrs, err := r.CIDRs()
		if err != nil {
			return nil, err
		}
		custom = append(e.without(cidrs, p), custom...)
		if r.Routes.IncludeAllowedIPs {
			for _, peer := range l.conf.Peers {
				for _, a := range peer.AllowedIPs {
					if a.Bits() > 1 {
						allowed = append(allowed, a)
					}
				}
			}
			allowed = e.without(allowed, p)
		}
	} else if x := p.Extras[l.name]; x != nil {
		services, custom = x.Services, x.CIDRs
	} else {
		return nil, nil // скоро закроется
	}
	var nets []netip.Prefix
	if len(services) > 0 {
		b, err := e.openBase()
		if err != nil {
			return nil, err
		}
		for _, id := range services {
			nets = append(nets, b.Nets(id)...)
			for _, u := range base.Lists(id) {
				if list, err := os.ReadFile(e.listCache(u)); err == nil {
					if p, err := parsePrefixList(list); err == nil {
						nets = append(nets, p...)
					}
				}
			}
		}
	}
	if l == e.main {
		nets = e.without(nets, p)
	}
	out := []static{{"custom_cidrs", custom}, {"allowed_ips", allowed}, {"services", nets}}
	for i := range out {
		out[i].prefixes = e.safe(l, out[i].prefixes, out[i].owner)
	}
	return out, nil
}

// applyStatic раздаёт постоянные подсети. Сначала все туннели отпускают
// лишнее, потом занимают своё: подсеть могла перейти от одного к другому.
func (e *Engine) applyStatic(r *config.Rules, p *policy.Policy) error {
	links := e.links()
	sets := make([][]static, len(links))
	for i, l := range links {
		var err error
		if sets[i], err = e.statics(l, r, p); err != nil {
			return err
		}
		for _, s := range sets[i] {
			l.routes.Shrink(s.owner, s.prefixes)
		}
	}
	for i, l := range links {
		for _, s := range sets[i] {
			for _, n := range s.prefixes {
				if n.IsSingleIP() {
					e.yield(l, n.Addr())
				}
			}
			if err := l.routes.SetStatic(s.owner, s.prefixes); err != nil {
				if l == e.main {
					return err
				}
				e.log.Warn("часть подсетей не направлена в туннель", "tunnel", l.name, "err", err)
			}
		}
	}
	return nil
}

// reconcile разбирает адреса сайтов по новым правилам и переносит их между
// туннелями, не дожидаясь нового DNS-запроса.
func (e *Engine) reconcile(p *policy.Policy) {
	e.pathMu.Lock()
	defer e.pathMu.Unlock()
	var moved []routes.Moved
	for _, l := range e.links() {
		moved = append(moved, l.routes.Reconcile(func(d string, a netip.Addr) (here, in bool) {
			t, in, _ := p.Route(d, a)
			return in && e.link(t) == l, in
		})...)
	}
	slices.SortFunc(moved, func(x, y routes.Moved) int {
		return cmp.Or(x.Addr.Compare(y.Addr), strings.Compare(x.Domain, y.Domain))
	})
	for _, m := range moved {
		t, _, _ := p.Route(m.Domain, m.Addr)
		if err := (router{e}).ensure(p, t, m.Domain, []netip.Addr{m.Addr}, m.TTL); err != nil {
			e.log.Debug("адрес не перенесён в другой туннель", "domain", m.Domain, "err", err)
		}
	}
}
