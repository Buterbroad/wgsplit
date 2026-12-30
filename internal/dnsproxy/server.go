// Package dnsproxy — локальный DNS-прокси. Для целевых доменов он сначала
// ставит маршрут в туннель и только потом отдаёт адрес приложению.
package dnsproxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"

	"wgsplit/internal/i18n"
	"wgsplit/internal/policy"
)

// Router направляет адреса в туннель до возврата из Ensure. Туннель задаётся
// именем профиля, пустое имя — главный.
type Router interface {
	Ensure(tunnel, domain string, addrs []netip.Addr, ttl time.Duration) error
	// Direct пускает адреса мимо туннеля, когда в туннель идёт всё остальное.
	// Возвращает те, для которых это удалось.
	Direct(domain string, addrs []netip.Addr) ([]netip.Addr, error)
}

// Link — туннель глазами DNS: свои серверы и доступные семейства адресов.
type Link struct {
	DNS        Group
	Has4, Has6 bool
}

func (l Link) has(v6 bool) bool { return v6 && l.Has6 || !v6 && l.Has4 }

type Options struct {
	Listen       string
	Direct       Group
	Tunnel       func(name string) (Link, error)
	Zones        map[string]Group // зона без точки в конце -> серверы
	Router       Router
	IsProtected  func(netip.Addr) bool // адреса самого WireGuard-сервера
	Log          *slog.Logger
	AllowPrivate bool // только для тестов: разрешить частные адреса целевых доменов
}

type Counters struct {
	Queries  uint64 `json:"queries"`
	Tunneled uint64 `json:"tunneled"`
	Blocked  uint64 `json:"blocked"`
	Failed   uint64 `json:"failed"`
}

type Server struct {
	opt     Options
	policy  atomic.Pointer[policy.Policy]
	cache   *cache
	flight  singleflight.Group
	servers []*dns.Server

	queries, tunneled, blocked, failed atomic.Uint64
}

func New(opt Options, p *policy.Policy) *Server {
	s := &Server{opt: opt, cache: newCache()}
	s.policy.Store(p)
	return s
}

func (s *Server) SetPolicy(p *policy.Policy) {
	s.policy.Store(p)
	s.cache.clear()
}

func (s *Server) Counters() Counters {
	return Counters{s.queries.Load(), s.tunneled.Load(), s.blocked.Load(), s.failed.Load()}
}

// Start занимает UDP и TCP порт; ошибка означает, что порт занят.
func (s *Server) Start() error {
	pc, err := net.ListenPacket("udp", s.opt.Listen)
	if err != nil {
		return i18n.Errorf("не удалось занять DNS-порт %s, вероятно, он занят другой программой: %w", s.opt.Listen, err)
	}
	l, err := net.Listen("tcp", s.opt.Listen)
	if err != nil {
		pc.Close()
		return i18n.Errorf("не удалось занять DNS-порт %s, вероятно, он занят другой программой: %w", s.opt.Listen, err)
	}
	s.servers = []*dns.Server{
		{PacketConn: pc, Handler: s},
		{Listener: l, Handler: s},
	}
	for _, srv := range s.servers {
		ready := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(ready) }
		failed := make(chan error, 1)
		go func() {
			err := srv.ActivateAndServe()
			failed <- err
			if err != nil {
				s.opt.Log.Error("DNS-прокси остановился", "err", err)
			}
		}()
		select {
		case <-ready:
		case err := <-failed:
			s.Stop()
			return errors.Join(i18n.New("DNS-прокси не запустился"), err)
		}
	}
	return nil
}

func (s *Server) Stop() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, srv := range s.servers {
		_ = srv.ShutdownContext(ctx)
	}
	s.servers = nil
}

func (s *Server) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	r := s.Handle(context.Background(), q)
	size := dns.MaxMsgSize
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		size = dns.MinMsgSize
		if o := q.IsEdns0(); o != nil {
			size = max(size, int(o.UDPSize()))
		}
	}
	r.Truncate(size)
	if err := w.WriteMsg(r); err != nil {
		s.opt.Log.Debug("не удалось отправить DNS-ответ", "err", err)
	}
}

func reply(q *dns.Msg, rcode int) *dns.Msg {
	r := new(dns.Msg)
	r.SetRcode(q, rcode)
	r.RecursionAvailable = true
	return r
}

// noData — «имя есть, записей такого типа нет». SOA разрешает кешировать ответ.
func noData(q *dns.Msg) *dns.Msg {
	r := reply(q, dns.RcodeSuccess)
	r.Ns = []dns.RR{&dns.SOA{
		Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
		Ns:  "wgsplit.invalid.", Mbox: "wgsplit.invalid.", Serial: 1, Refresh: 60, Retry: 60, Expire: 60, Minttl: 60,
	}}
	return r
}

// Handle обрабатывает один запрос целиком; используется и сервером, и самим wgsplit.
func (s *Server) Handle(ctx context.Context, q *dns.Msg) *dns.Msg {
	s.queries.Add(1)
	if q.Opcode != dns.OpcodeQuery {
		return reply(q, dns.RcodeNotImplemented)
	}
	if len(q.Question) != 1 {
		return reply(q, dns.RcodeFormatError)
	}
	r, err := s.handle(ctx, q)
	if err != nil {
		s.failed.Add(1)
		s.opt.Log.Warn("DNS-запрос не выполнен", "name", q.Question[0].Name, "type", dns.TypeToString[q.Question[0].Qtype], "err", err)
		r = reply(q, dns.RcodeServerFailure)
	}
	// Ответ собирается под конкретный запрос: свои ID, вопрос и EDNS.
	r.Id, r.Question, r.Response, r.RecursionDesired = q.Id, q.Question, true, q.RecursionDesired
	r.Extra = nil
	if o := q.IsEdns0(); o != nil {
		r.SetEdns0(1232, o.Do())
	}
	return r
}

func (s *Server) handle(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	qu := q.Question[0]
	name := strings.ToLower(strings.TrimSuffix(qu.Name, "."))

	// Стандартный сигнал Firefox не включать собственный DoH в обход системного DNS.
	if name == "use-application-dns.net" {
		return reply(q, dns.RcodeNameError), nil
	}
	p := s.policy.Load()
	d := p.Decide(name)
	if d.Explicit {
		return s.handleTarget(ctx, q, name, d.Tunnel)
	}
	for zone := name; zone != ""; {
		if g, ok := s.opt.Zones[zone]; ok {
			// Внутренние зоны остаются на своих серверах в любом режиме.
			return s.handleMode(ctx, q, name, p, policy.Decision{Action: policy.Direct}, g, "z")
		}
		_, zone, _ = strings.Cut(zone, ".")
	}
	// Когда путь решает адрес, спрашивается DNS с той стороны, куда идёт
	// большинство сайтов: CDN подбирает ближайший к нему сервер.
	if d.Action == policy.Tunnel || d.Action == policy.ByIP && p.DefaultTunnel() {
		l, err := s.opt.Tunnel(d.Tunnel)
		if err != nil {
			return nil, err
		}
		return s.handleMode(ctx, q, name, p, d, l.DNS, "t:"+d.Tunnel)
	}
	return s.handleMode(ctx, q, name, p, d, s.opt.Direct, "d")
}

// handleMode отвечает за домены без собственного правила: их путь задаёт режим.
func (s *Server) handleMode(ctx context.Context, q *dns.Msg, name string, p *policy.Policy, d policy.Decision, g Group, path string) (*dns.Msg, error) {
	if d.Action == policy.Direct && !p.DefaultTunnel() {
		return s.query(ctx, q, g, path)
	}
	qt := q.Question[0].Qtype
	if qt == dns.TypeANY {
		return noData(q), nil
	}
	if d.Action == policy.Tunnel && (qt == dns.TypeA || qt == dns.TypeAAAA) {
		l, err := s.opt.Tunnel(d.Tunnel)
		if err != nil {
			return nil, err
		}
		if !l.has(qt == dns.TypeAAAA) {
			s.blocked.Add(1)
			return noData(q), nil
		}
	}
	r, err := s.query(ctx, q, g, path)
	if err != nil {
		return nil, err
	}
	if qt == dns.TypeHTTPS || qt == dns.TypeSVCB {
		stripHints(r)
		return r, nil
	}
	if qt != dns.TypeA && qt != dns.TypeAAAA {
		return r, nil
	}
	tunnels := map[string][]netip.Addr{}
	var direct []netip.Addr
	drop := map[netip.Addr]bool{}
	for _, rr := range r.Answer {
		a, ok := addrOf(rr)
		if !ok || !s.routable(a) {
			continue // локальные адреса и сам VPN-сервер и так доступны без туннеля
		}
		to, in := d.Tunnel, d.Action == policy.Tunnel
		if d.Action == policy.ByIP {
			to, in = p.DecideIP(d, a)
		}
		if !in {
			direct = append(direct, a)
			continue
		}
		l, err := s.opt.Tunnel(to)
		if err != nil {
			return nil, err
		}
		if l.has(a.Is6()) {
			tunnels[to] = append(tunnels[to], a)
		} else {
			drop[a] = true
		}
	}
	if len(direct) > 0 && p.DefaultTunnel() {
		ok, err := s.opt.Router.Direct(name, direct)
		if err != nil {
			s.opt.Log.Warn("прямой маршрут не поставлен, сайт откроется через туннель", "name", name, "err", err)
		}
		if qt == dns.TypeAAAA {
			// Без обычного IPv6 приложение должно перейти на IPv4.
			for _, a := range direct {
				drop[a] = !slices.Contains(ok, a)
			}
		}
	}
	for _, to := range slices.Sorted(maps.Keys(tunnels)) {
		if err := s.opt.Router.Ensure(to, name, tunnels[to], time.Duration(lifetime(r))*time.Second); err != nil {
			return nil, err
		}
	}
	if len(tunnels) > 0 {
		s.tunneled.Add(1)
	}
	had := len(tunnels) + len(direct) + len(drop)
	r.Answer = slices.DeleteFunc(r.Answer, func(rr dns.RR) bool {
		a, ok := addrOf(rr)
		return ok && drop[a]
	})
	if had > 0 && !slices.ContainsFunc(r.Answer, func(rr dns.RR) bool { _, ok := addrOf(rr); return ok }) {
		s.blocked.Add(1)
		return noData(q), nil
	}
	return r, nil
}

func addrOf(rr dns.RR) (netip.Addr, bool) {
	var ip net.IP
	switch v := rr.(type) {
	case *dns.A:
		ip = v.A
	case *dns.AAAA:
		ip = v.AAAA
	default:
		return netip.Addr{}, false
	}
	a, ok := netip.AddrFromSlice(ip)
	return a.Unmap(), ok
}

// stripHints убирает адреса из HTTPS-записей: по ним приложение подключилось
// бы раньше, чем для адреса выбран путь.
func stripHints(r *dns.Msg) {
	hint := func(kv dns.SVCBKeyValue) bool {
		return kv.Key() == dns.SVCB_IPV4HINT || kv.Key() == dns.SVCB_IPV6HINT
	}
	for _, rr := range r.Answer {
		switch v := rr.(type) {
		case *dns.HTTPS:
			v.Value = slices.DeleteFunc(v.Value, hint)
		case *dns.SVCB:
			v.Value = slices.DeleteFunc(v.Value, hint)
		}
	}
}

func (s *Server) handleTarget(ctx context.Context, q *dns.Msg, name, tunnel string) (*dns.Msg, error) {
	l, err := s.opt.Tunnel(tunnel)
	if err != nil {
		return nil, err
	}
	qt := q.Question[0].Qtype
	switch {
	case qt == dns.TypeA && !l.Has4, qt == dns.TypeAAAA && !l.Has6:
		// Семейства нет в туннеле: иначе браузер пойдёт напрямую через провайдера.
		s.blocked.Add(1)
		return noData(q), nil
	case qt == dns.TypeHTTPS, qt == dns.TypeSVCB, qt == dns.TypeANY:
		// ipv4hint/ipv6hint и TargetName позволяют подключиться, минуя A/AAAA.
		return noData(q), nil
	}
	r, err := s.query(ctx, q, l.DNS, "t:"+tunnel)
	if err != nil {
		return nil, err
	}
	if qt != dns.TypeA && qt != dns.TypeAAAA {
		return r, nil
	}
	var addrs []netip.Addr
	kept := make([]dns.RR, 0, len(r.Answer))
	dropped := 0
	for _, rr := range r.Answer {
		if t := rr.Header().Rrtype; t != dns.TypeA && t != dns.TypeAAAA {
			kept = append(kept, rr)
			continue
		}
		a, ok := addrOf(rr)
		if !ok || a.Is6() != (qt == dns.TypeAAAA) || !s.routable(a) {
			dropped++
			s.opt.Log.Warn("адрес из DNS-ответа отброшен", "name", name, "ip", a)
			continue
		}
		addrs = append(addrs, a)
		kept = append(kept, rr)
	}
	if len(addrs) == 0 {
		if dropped > 0 {
			return nil, i18n.New("в ответе нет допустимых адресов")
		}
		return r, nil
	}
	r.Answer = kept
	// Ключевой порядок: сначала маршрут в ядре, потом ответ. Не удалось
	// поставить маршрут — SERVFAIL, а не адрес, который уйдёт мимо туннеля.
	if err := s.opt.Router.Ensure(tunnel, name, addrs, time.Duration(lifetime(r))*time.Second); err != nil {
		return nil, err
	}
	s.tunneled.Add(1)
	return r, nil
}

// routable отсекает адреса, маршрут на которые сломал бы локальную сеть
// или сам туннель.
func (s *Server) routable(a netip.Addr) bool {
	if s.opt.IsProtected != nil && s.opt.IsProtected(a) {
		return false
	}
	if !a.IsGlobalUnicast() {
		return false
	}
	return s.opt.AllowPrivate || !a.IsPrivate()
}

func (s *Server) query(ctx context.Context, q *dns.Msg, g Group, path string) (*dns.Msg, error) {
	qu := q.Question[0]
	o := q.IsEdns0()
	do := o != nil && o.Do()
	key := fmt.Sprintf("%s|%s|%d|%d|%t|%t", path, strings.ToLower(qu.Name), qu.Qtype, qu.Qclass, do, q.CheckingDisabled)
	if m := s.cache.get(key, time.Now()); m != nil {
		return m, nil
	}
	// Одинаковые одновременные запросы вкладок уходят наружу один раз.
	v, err, _ := s.flight.Do(key, func() (any, error) {
		m := new(dns.Msg)
		m.Id = dns.Id()
		m.RecursionDesired = true
		m.CheckingDisabled = q.CheckingDisabled
		m.Question = []dns.Question{qu}
		m.SetEdns0(1232, do)
		r, err := g.Exchange(context.WithoutCancel(ctx), m)
		if err != nil {
			return nil, err
		}
		for _, rr := range r.Answer {
			rr.Header().Ttl = min(rr.Header().Ttl, maxTTL)
		}
		s.cache.put(key, r, time.Now())
		return r, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*dns.Msg).Copy(), nil
}

// Lookup резолвит имя по тем же правилам, что и для приложений.
func (s *Server) Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return lookup(ctx, host, func(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
		r := s.Handle(ctx, m)
		if r.Rcode != dns.RcodeSuccess {
			return nil, errors.New(dns.RcodeToString[r.Rcode])
		}
		return r, nil
	})
}

// Lookup резолвит имя напрямую через группу серверов.
func (g Group) Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return lookup(ctx, host, g.Exchange)
}

// lookup возвращает сначала IPv4, затем IPv6.
func lookup(ctx context.Context, host string, ex func(context.Context, *dns.Msg) (*dns.Msg, error)) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	var out []netip.Addr
	var errs []error
	for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(host), t)
		r, err := ex(ctx, m)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, rr := range r.Answer {
			switch v := rr.(type) {
			case *dns.A:
				if a, ok := netip.AddrFromSlice(v.A); ok {
					out = append(out, a.Unmap())
				}
			case *dns.AAAA:
				if a, ok := netip.AddrFromSlice(v.AAAA); ok {
					out = append(out, a)
				}
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.Join(append(errs, i18n.Errorf("%s: нет адресов", host))...)
	}
	return out, nil
}
