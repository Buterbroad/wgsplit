package engine

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"time"

	"wgsplit/internal/base"
	"wgsplit/internal/config"
	"wgsplit/internal/i18n"
	"wgsplit/internal/netcfg"
	"wgsplit/internal/osdns"
	"wgsplit/internal/policy"
	"wgsplit/internal/routes"
)

const bypassFile = "direct-routes.jsonl"

// Recover убирает прямые маршруты, оставшиеся после сбоя.
func Recover(stateDir string) error {
	return routes.RecoverBypass(&netcfg.Interface{}, filepath.Join(stateDir, bypassFile))
}

func (e *Engine) openBase() (*base.Base, error) { return base.Open(e.state) }

// halves — всё адресное пространство двумя половинами, как в wg-quick:
// обычный маршрут по умолчанию остаётся на месте и снова действует сразу
// после удаления этих.
func halves(v4, v6 bool) (out []netip.Prefix) {
	if v4 {
		out = append(out, netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1"))
	}
	if v6 {
		out = append(out, netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1"))
	}
	return out
}

var private = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fc00::/7"),
}

// directHosts — серверы, до которых нужно доставать мимо туннеля при любом режиме.
func (e *Engine) directHosts(p *policy.Policy) (out []netip.Prefix) {
	add := func(a netip.Addr) {
		// Частные адреса уже покрыты локальной сетью.
		if a = a.Unmap(); a.IsGlobalUnicast() && !a.IsPrivate() {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	for _, a := range e.servers() {
		add(a)
	}
	named := len(p.Extras) > 0
	for _, peer := range e.main.conf.Peers {
		host, _, _ := net.SplitHostPort(peer.Endpoint)
		_, err := netip.ParseAddr(host)
		named = named || host != "" && err != nil
	}
	// Когда напрямую не идёт ничего, прямой DNS нужен, только чтобы найти сам сервер.
	if p.Mode != config.ModeAll || named {
		for _, u := range e.direct {
			add(u.Addr())
		}
	}
	for _, g := range e.zones {
		for _, u := range g {
			add(u.Addr())
		}
	}
	return out
}

func (e *Engine) bypassStatic(r *config.Rules, p *policy.Policy) ([]netip.Prefix, error) {
	cidrs, err := r.CIDRs()
	if err != nil {
		return nil, err
	}
	cidrs = append(cidrs, p.CIDRs...)
	for _, x := range p.Extras {
		cidrs = append(cidrs, x.CIDRs...)
	}
	for _, peer := range e.main.conf.Peers {
		cidrs = append(cidrs, peer.AllowedIPs...)
	}
	out := e.directHosts(p)
	for _, n := range private {
		if !slices.Contains(cidrs, n) {
			out = append(out, n)
		}
	}
	return out, nil
}

// apply переключает политику так, чтобы в любой момент путь к серверам
// WireGuard оставался мимо туннелей.
func (e *Engine) apply(r *config.Rules, p *policy.Policy) error {
	e.applyMu.Lock()
	defer e.applyMu.Unlock()
	e.mu.Lock()
	old := e.policy
	e.mu.Unlock()
	was, full := old != nil && old.DefaultTunnel(), p.DefaultTunnel()
	m := e.main

	fresh := e.prepare(r, p)
	e.guard()
	if full {
		static, err := e.bypassStatic(r, p)
		if err == nil {
			err = e.bypass.Enable(static)
		}
		if err != nil {
			if !was {
				e.bypass.Disable()
			}
			return err
		}
	}
	// Дополнительные туннели включаются, когда путь к их серверам уже готов.
	for _, l := range fresh {
		e.raise(l)
	}
	if full {
		if err := m.routes.SetStatic("default", halves(m.nic.Has4, false)); err != nil {
			_ = m.routes.SetStatic("default", nil)
			e.bypass.Disable()
			return err
		}
		if err := m.routes.SetStatic("default6", halves(false, m.nic.Has6)); err != nil {
			e.log.Warn("весь IPv6 в туннель не направлен", "err", err)
		}
		if !m.nic.Has6 && !was {
			e.log.Warn("в туннеле нет IPv6: сайты откроются по IPv4, но программа, которая подключается к IPv6-адресу без DNS, пойдёт напрямую")
		}
	}
	if err := e.applyStatic(r, p); err != nil {
		return err
	}
	for _, id := range p.Unknown {
		e.log.Warn("сервиса нет в базе, правило пропущено", "service", id)
	}

	e.mu.Lock()
	e.rules, e.policy = r, p
	e.mu.Unlock()
	if e.dns != nil && p != old {
		e.dns.SetPolicy(p)
	}
	if !full {
		_ = m.routes.SetStatic("default", nil)
		_ = m.routes.SetStatic("default6", nil)
	}
	e.reconcile(p)
	if !full || old != nil && old.Mode != p.Mode {
		// Адреса, отправленные напрямую прежним режимом, больше не нужны.
		e.bypass.Forget()
	}
	if e.retire(p) && full {
		// Маршруты к серверам закрытых туннелей больше не нужны.
		if static, err := e.bypassStatic(r, p); err == nil {
			_ = e.bypass.Enable(static)
		}
	}
	if !full {
		e.bypass.Disable()
	}
	return nil
}

// router решает, чей маршрут действует для адреса, найденного по DNS.
type router struct{ e *Engine }

func (r router) policy() *policy.Policy {
	r.e.mu.Lock()
	defer r.e.mu.Unlock()
	return r.e.policy
}

func (r router) Ensure(tunnel, domain string, addrs []netip.Addr, ttl time.Duration) error {
	r.e.pathMu.Lock()
	defer r.e.pathMu.Unlock()
	return r.ensure(r.policy(), tunnel, domain, addrs, ttl)
}

func (r router) ensure(p *policy.Policy, tunnel, domain string, addrs []netip.Addr, ttl time.Duration) error {
	want := r.e.link(tunnel)
	if want == nil {
		return i18n.Errorf("туннель %s не поднят", tunnel)
	}
	for _, a := range addrs {
		to := want
		// Маршрут на адрес бывает только один. Если адрес CDN нужен двум
		// туннелям, его получает более точное правило, при равных — первое.
		for _, l := range r.e.links() {
			if l == want || !l.routes.Has(a) {
				continue
			}
			if _, _, rank := p.Route(domain, a); rank > r.rank(p, l, a) {
				l.routes.Release(a)
			} else {
				to = l
				r.e.log.Debug("адрес уже занят другим туннелем", "domain", domain, "ip", a, "tunnel", l.name)
			}
		}
		full := p.DefaultTunnel()
		if full {
			r.e.bypass.Release([]netip.Addr{a})
		}
		if err := to.routes.Ensure(domain, []netip.Addr{a}, ttl); err != nil {
			if !full || to != r.e.main {
				return err
			}
			// В главный туннель и так ведёт общий маршрут. Отдельный нужен
			// для учёта, поэтому его отсутствие не мешает отдать ответ.
			r.e.log.Debug("адрес идёт по общему маршруту", "domain", domain, "err", err)
		}
	}
	return nil
}

// rank — самое важное правило, по которому адрес сейчас держит туннель l.
func (r router) rank(p *policy.Policy, l *link, a netip.Addr) policy.Rank {
	domains, static := l.routes.Domains(a)
	if static {
		return policy.ByRule
	}
	best := policy.Rank(-1)
	for _, d := range domains {
		if t, in, rank := p.Route(d, a); in && r.e.link(t) == l {
			best = max(best, rank)
		}
	}
	return best
}

func (r router) Direct(domain string, addrs []netip.Addr) ([]netip.Addr, error) {
	r.e.pathMu.Lock()
	defer r.e.pathMu.Unlock()
	var shared, own []netip.Addr
	links := r.e.links()
	for _, a := range addrs {
		if slices.ContainsFunc(links, func(l *link) bool { return l.routes.Has(a) }) {
			shared = append(shared, a)
		} else {
			own = append(own, a)
		}
	}
	if len(shared) > 0 {
		r.e.log.Debug("адрес занят заворачиваемым сайтом и остаётся в туннеле", "domain", domain, "ips", shared)
	}
	ok, err := r.e.bypass.Ensure(own)
	return append(ok, shared...), err
}

func (e *Engine) watchNetwork(ctx context.Context) {
	defer e.wg.Done()
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.bypass.Tick()
		}
	}
}

// updateBase раз в сутки обновляет базу сервисов и стран, если правила её используют.
func (e *Engine) updateBase(ctx context.Context) {
	defer e.wg.Done()
	wait := 15 * time.Second // туннель должен успеть подняться
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = time.Hour
		e.mu.Lock()
		p := e.policy
		e.mu.Unlock()
		if !p.UsesBase {
			continue
		}
		if b, err := e.openBase(); err == nil && time.Since(b.Date) < 24*time.Hour && b.Downloaded(p.Countries) {
			continue
		}
		err := base.Update(ctx, e.state, p.Countries, func(ctx context.Context, url string) ([]byte, error) { return e.fetch(ctx, url, 16<<20) })
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			err = e.rebuild()
		}
		if err != nil {
			e.log.Warn("база сервисов не обновлена, повтор через час", "err", err)
			continue
		}
		e.log.Info("база сервисов обновлена")
	}
}

func (e *Engine) rebuild() error {
	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()
	e.mu.Lock()
	r := e.rules
	e.mu.Unlock()
	p, err := policy.New(r, e.main.name, e.openBase)
	if err != nil {
		return err
	}
	return e.apply(r, p)
}

// Reload применяет режим, домены, сервисы и подсети без разрыва туннеля.
func (e *Engine) Reload(r *config.Rules) error {
	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()
	p, err := policy.New(r, e.main.name, e.openBase)
	if err != nil {
		return err
	}
	if err := e.apply(r, p); err != nil {
		return i18n.Errorf("правила не применены: %w", err)
	}
	select {
	case e.refresh <- struct{}{}:
	default:
	}
	osdns.Flush()
	e.log.Info("правила перечитаны", "mode", p.Mode, "rules", p.Count)
	return nil
}
