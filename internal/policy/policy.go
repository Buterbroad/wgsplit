// Package policy решает, каким путём идёт домен или адрес.
package policy

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"wgsplit/internal/base"
	"wgsplit/internal/config"
	"wgsplit/internal/match"
)

type Action int

const (
	Direct Action = iota
	Tunnel
	ByIP // по имени не понять, решает адрес из DNS-ответа
)

// Decision — решение по имени. Rule пусто, если отдельного правила нет;
// Explicit — путь задал сам пользователь, а не режим. Tunnel — профиль
// дополнительного туннеля, пусто у главного.
type Decision struct {
	Action   Action
	Rule     string
	Explicit bool
	Tunnel   string
	country  bool
	foreign  bool // ByIP: сайт известный зарубежный, спор только между путём режима и США
}

// Rank — чьё правило важнее, когда один адрес нужен двум туннелям.
type Rank int

const (
	ByMode Rank = iota
	ByCountry
	ByRule
)

// Extra — что назначено дополнительному туннелю.
type Extra struct {
	Targets  []string
	Services []string
	CIDRs    []netip.Prefix
}

type group struct {
	tunnel string
	m      *match.Matcher
}

type country struct {
	code   string
	tunnel string
	names  *match.Matcher
	geo    *base.Ranges
}

// Policy неизменяема после создания.
type Policy struct {
	Mode string
	// Unknown — сервисы из rules.yaml, которых нет в базе.
	Unknown []string
	// Services и CIDRs — сервисы и назначенные подсети главного туннеля.
	Services []string
	CIDRs    []netip.Prefix
	// Extras — дополнительные туннели по имени профиля.
	Extras map[string]*Extra
	// Count — число правил, заданных пользователем.
	Count int
	// UsesBase: решения зависят от базы сервисов и стран.
	UsesBase bool
	// Countries — страны, адреса которых нужны правилам.
	Countries []string

	own       *match.Matcher    // домены, введённые пользователем
	owner     map[string]string // правило из own -> туннель
	lists     []group           // сервисы и пресеты по порядку
	countries []country         // страны, назначенные туннелям
	home      []country         // российские или местные ресурсы текущего режима
	foreign   *match.Matcher    // заведомо зарубежные: их кеши в сетях местных провайдеров не считаются местными
}

func add(m *match.Matcher, rules []base.Rule, id string) {
	for _, r := range rules {
		label := id + ": " + r.String()
		switch r.Kind {
		case base.Domain:
			m.AddTree(r.Value, label)
		case base.Full:
			m.AddFull(r.Value, label)
		case base.Keyword:
			m.AddTest(func(s string) bool { return strings.Contains(s, r.Value) }, label)
		case base.Regexp:
			if re, err := regexp.Compile(r.Value); err == nil {
				m.AddTest(re.MatchString, label)
			}
		}
	}
}

// Active убирает из правил сервиса выключенные в disabled_domains.
func Active(r *config.Rules, rules []base.Rule) []base.Rule {
	if len(r.DisabledDomains) == 0 {
		return rules
	}
	out := make([]base.Rule, 0, len(rules))
	for _, x := range rules {
		if x.Kind != base.Domain && x.Kind != base.Full {
			out = append(out, x)
			continue
		}
		self, subs := r.Disabled(x.Value), x.Kind == base.Full || r.Disabled("*."+x.Value)
		switch {
		case self && subs:
		case self: // остаются только поддомены
			out = append(out, base.Rule{Kind: base.Regexp, Value: `\.` + regexp.QuoteMeta(x.Value) + `$`})
		case subs:
			out = append(out, base.Rule{Kind: base.Full, Value: x.Value})
		default:
			out = append(out, x)
		}
	}
	return out
}

// New строит политику; main — главный профиль. База нужна не всегда: open
// вызывается по требованию.
func New(r *config.Rules, main string, open func() (*base.Base, error)) (*Policy, error) {
	p := &Policy{Mode: r.Mode(), Extras: map[string]*Extra{}, own: match.Empty(), owner: map[string]string{}}
	assigned, err := r.Assignments()
	if err != nil {
		return nil, err
	}
	var b *base.Base
	p.UsesBase = p.Mode == config.ModeRussian || p.Mode == config.ModeWestern || p.Mode == config.ModeSelected && len(r.Services) > 0 ||
		slices.ContainsFunc(assigned, func(a config.Assignment) bool {
			return a.Kind == config.TargetCountry || a.Kind == config.TargetService
		})
	if p.UsesBase {
		if b, err = open(); err != nil {
			return nil, err
		}
	}
	countryOf := func(tunnel, code string) country {
		c := country{code, tunnel, match.Empty(), b.Geo(code)}
		add(c.names, b.CountryRules(code), code)
		if !slices.Contains(p.Countries, code) {
			p.Countries = append(p.Countries, code)
		}
		return c
	}

	taken := map[string]bool{} // сервисы, отданные туннелям
	var domains []string
	for _, a := range assigned {
		tunnel := a.Profile
		if tunnel == main {
			tunnel = ""
		} else if p.Extras[tunnel] == nil {
			p.Extras[tunnel] = &Extra{}
		}
		x := p.Extras[tunnel]
		if x != nil {
			x.Targets = append(x.Targets, a.Target)
		}
		p.Count++
		switch a.Kind {
		case config.TargetCountry:
			p.countries = append(p.countries, countryOf(tunnel, a.Target))
		case config.TargetCIDR:
			if x != nil {
				x.CIDRs = append(x.CIDRs, a.Prefix)
			} else {
				p.CIDRs = append(p.CIDRs, a.Prefix)
			}
		case config.TargetDomain:
			p.owner[a.Target] = tunnel
			domains = append(domains, a.Target)
		case config.TargetService:
			taken[a.Target] = true
			if !b.Has(a.Target) {
				p.Unknown = append(p.Unknown, a.Target)
				continue
			}
			if x != nil {
				x.Services = append(x.Services, a.Target)
			} else {
				p.Services = append(p.Services, a.Target)
			}
			p.Count += b.Count(a.Target) - 1
			m := match.Empty()
			add(m, Active(r, b.Rules(a.Target)), a.Target)
			p.lists = append(p.lists, group{tunnel, m})
		}
	}

	// «*.example.com» точнее, чем «example.com» с поддоменами, поэтому раньше.
	slices.Sort(domains)
	for _, d := range domains {
		if strings.HasPrefix(d, "*.") {
			p.own.AddRule(d, d)
		} else {
			p.own.AddTree(d, d)
		}
	}
	custom := r.Custom()
	for _, d := range custom {
		n, err := match.Normalize(d)
		if err != nil {
			return nil, err
		}
		if _, ok := p.owner[n]; !ok {
			p.owner[n] = ""
			p.own.AddRule(n, n)
		}
	}
	p.Count += len(custom)

	if p.Mode == config.ModeSelected {
		domains := r.Domains()
		m, err := match.New(domains)
		if err != nil {
			return nil, err
		}
		p.Count += len(domains) - len(custom)
		for _, id := range r.Services {
			if taken[id] {
				continue
			}
			if !b.Has(id) {
				p.Unknown = append(p.Unknown, id)
				continue
			}
			p.Services = append(p.Services, id)
			p.Count += b.Count(id)
			add(m, Active(r, b.Rules(id)), id)
		}
		p.lists = append(p.lists, group{"", m})
	}
	switch p.Mode {
	case config.ModeRussian:
		p.home = []country{countryOf("", "ru")}
	case config.ModeWestern:
		p.home = []country{countryOf("", "ru"), countryOf("", "by")}
	}
	if len(p.home) > 0 || len(p.countries) > 0 {
		p.foreign = match.Empty()
		add(p.foreign, b.Rules("geolocation-!cn"), "geolocation-!cn")
	}
	return p, nil
}

// DefaultTunnel: в туннель идёт всё, что не отправлено напрямую.
func (p *Policy) DefaultTunnel() bool {
	return p.Mode == config.ModeAll || p.Mode == config.ModeWestern
}

func (p *Policy) Decide(name string) Decision {
	if r, ok := p.own.Match(name); ok {
		return Decision{Action: Tunnel, Rule: r, Explicit: true, Tunnel: p.owner[r]}
	}
	for _, g := range p.lists {
		if r, ok := g.m.Match(name); ok {
			return Decision{Action: Tunnel, Rule: r, Explicit: true, Tunnel: g.tunnel}
		}
	}
	for _, c := range p.countries {
		if r, ok := c.names.Match(name); ok {
			return Decision{Action: Tunnel, Rule: r, Tunnel: c.tunnel, country: true}
		}
	}
	home, abroad := Tunnel, Direct
	switch p.Mode {
	case config.ModeAll:
		abroad = Tunnel
	case config.ModeWestern:
		home, abroad = Direct, Tunnel
	}
	for _, c := range p.home {
		if r, ok := c.names.Match(name); ok {
			return Decision{Action: home, Rule: r}
		}
	}
	if p.foreign == nil {
		return Decision{Action: abroad}
	}
	if r, ok := p.foreign.Match(name); ok {
		// Сами США — это и есть большинство таких сайтов: без проверки адреса
		// назначение по стране обошло бы Google, GitHub и Reddit.
		if slices.ContainsFunc(p.countries, func(c country) bool { return c.code == broad }) {
			return Decision{Action: ByIP, foreign: true}
		}
		if len(p.home) == 0 {
			r = "" // страны назначены другим туннелям, путь задаёт режим
		}
		return Decision{Action: abroad, Rule: r}
	}
	return Decision{Action: ByIP}
}

// broad — страна, где зарегистрированы адреса большинства зарубежных сайтов.
const broad = "us"

// DecideIP: в какой туннель идёт адрес, если имя ничего не сказало.
func (p *Policy) DecideIP(d Decision, a netip.Addr) (tunnel string, in bool) {
	t, in, _ := p.byIP(d, a)
	return t, in
}

func (p *Policy) byIP(d Decision, a netip.Addr) (tunnel string, in bool, rank Rank) {
	for _, c := range p.countries {
		if (!d.foreign || c.code == broad) && c.geo.Contains(a) {
			return c.tunnel, true, ByCountry
		}
	}
	if d.foreign {
		return "", p.DefaultTunnel(), ByMode
	}
	switch p.Mode {
	case config.ModeAll:
		return "", true, ByMode
	case config.ModeSelected:
		return "", false, ByMode
	}
	home := slices.ContainsFunc(p.home, func(c country) bool { return c.geo.Contains(a) })
	return "", home == (p.Mode == config.ModeRussian), ByMode
}

// Route — итоговое решение для пары имя и адрес.
func (p *Policy) Route(name string, a netip.Addr) (tunnel string, in bool, rank Rank) {
	d := p.Decide(name)
	switch {
	case d.Action == ByIP:
		return p.byIP(d, a)
	case d.Explicit:
		rank = ByRule
	case d.country:
		rank = ByCountry
	}
	return d.Tunnel, d.Action == Tunnel, rank
}
