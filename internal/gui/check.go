package gui

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"wgsplit/internal/base"
	"wgsplit/internal/config"
	"wgsplit/internal/daemon"
	"wgsplit/internal/engine"
	"wgsplit/internal/i18n"
	"wgsplit/internal/match"
	"wgsplit/internal/policy"
)

const checkTimeout = 8 * time.Second

// Route — куда на самом деле ушло соединение.
type Route struct {
	IP     string `json:"ip"`
	Tunnel bool   `json:"tunnel"`
	Want   bool   `json:"want"` // адрес должен идти в туннель
	// Via и WantVia — профиль туннеля: какой оказался и какой нужен.
	Via     string `json:"via"`
	WantVia string `json:"wantVia"`
	Millis  int64  `json:"ms"`
	Error   string `json:"error"`
}

// Result — итог проверки домена. Verdict: ok, leak, shared, fail, off.
type Result struct {
	Host    string  `json:"host"`
	Rule    string  `json:"rule"` // пусто, если путь задал режим
	Verdict string  `json:"verdict"`
	Text    string  `json:"text"`
	Routes  []Route `json:"routes"`
	HTTP    int     `json:"http"`
}

// viaTunnel: ОС выбрала для соединения адрес интерфейса туннеля. Это факт
// маршрутизации, а не предположение по правилам.
func viaTunnel(c net.Conn, st *engine.Status) (profile string, ok bool) {
	ap, err := netip.ParseAddrPort(c.LocalAddr().String())
	if st == nil || err != nil {
		return "", false
	}
	a := ap.Addr().Unmap()
	if slices.Contains(st.Addresses, a) {
		return st.Profile, true
	}
	for _, x := range st.Extras {
		if slices.Contains(x.Addresses, a) {
			return x.Profile, true
		}
	}
	return "", false
}

func (a *App) running() (*engine.Status, error) {
	st, err := a.status()
	if errors.Is(err, daemon.ErrNotRunning) {
		return nil, nil
	}
	return st, err
}

// Check резолвит домен через системный DNS, как браузер, открывает к нему
// настоящие соединения и смотрит, через какой интерфейс они ушли.
func (a *App) Check(domain string) (*Result, error) {
	host, err := match.Normalize(domain)
	if err != nil {
		return nil, err
	}
	host = strings.TrimPrefix(host, "*.")
	r, err := config.Load(a.p.Rules())
	if err != nil {
		return nil, err
	}
	active, _ := a.p.Active()
	pol, err := policy.New(r, active, func() (*base.Base, error) { return base.Open(a.p.State) })
	if err != nil {
		return nil, err
	}
	st, err := a.running()
	if err != nil {
		return nil, err
	}
	res := &Result{Host: host, Routes: []Route{}}
	d := pol.Decide(host)
	res.Rule = d.Rule
	if st != nil && d.Tunnel != "" {
		for _, x := range st.Extras {
			if x.Profile == d.Tunnel && x.Error != "" {
				// DNS-прокси не отдаёт адрес, чтобы сайт не пошёл напрямую.
				res.Verdict, res.Text = "fail", i18n.Sprintf("туннель %s не поднят, сайт закрыт", d.Tunnel)
				return res, nil
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*checkTimeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		res.Verdict, res.Text = "fail", i18n.T("имя не найдено в DNS")
		return res, nil
	}
	seen := map[bool]bool{} // по одному адресу каждого семейства
	for _, ip := range ips {
		ip = ip.Unmap()
		if seen[ip.Is6()] {
			continue
		}
		seen[ip.Is6()] = true
		rt, code := probe(ctx, host, ip, st)
		if rt.WantVia, rt.Want = wants(r, pol, host, ip); rt.Want && rt.WantVia == "" {
			rt.WantVia = active
		}
		res.Routes = append(res.Routes, rt)
		if res.HTTP == 0 {
			res.HTTP = code
		}
	}
	res.Verdict, res.Text = verdict(res, st != nil, pol.DefaultTunnel())
	return res, nil
}

// wants повторяет решение DNS-прокси для пары имя и адрес.
func wants(r *config.Rules, p *policy.Policy, host string, ip netip.Addr) (tunnel string, in bool) {
	if d := p.Decide(host); d.Explicit {
		return d.Tunnel, true
	}
	for z := range r.DNS.ForwardZones {
		z = strings.ToLower(strings.Trim(strings.TrimPrefix(z, "*"), "."))
		if host == z || strings.HasSuffix(host, "."+z) {
			return "", false
		}
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return "", false
	}
	tunnel, in, _ = p.Route(host, ip)
	return tunnel, in
}

func verdict(r *Result, running, defaultTunnel bool) (string, string) {
	var tunnel, direct, leak, extra, other int
	via := ""
	for _, x := range r.Routes {
		switch {
		case x.Error != "" && !x.Tunnel && x.Millis == 0:
			// Семейство адресов недоступно, путь неизвестен.
		case x.Tunnel:
			tunnel++
			if !x.Want {
				extra++
			} else if via = x.Via; x.Via != x.WantVia {
				other++
			}
		default:
			direct++
			if x.Want {
				leak++
			}
		}
	}
	switch {
	case !running && direct > 0:
		return "off", i18n.T("напрямую: туннель выключен")
	case tunnel+direct == 0:
		return "fail", i18n.T("сервер не отвечает")
	case leak > 0:
		return "leak", i18n.T("должен идти в туннель, но идёт напрямую")
	case extra > 0 && defaultTunnel:
		return "shared", i18n.T("должен идти напрямую, но идёт через туннель")
	case other > 0:
		return "shared", i18n.Sprintf("идёт через %s: этот IP уже занят другим сайтом", via)
	case tunnel > extra:
		return "ok", i18n.T("идёт через туннель")
	case extra > 0:
		return "shared", i18n.T("правила нет, но IP общий с сайтом из туннеля")
	}
	return "ok", i18n.T("идёт напрямую")
}

func probe(ctx context.Context, host string, ip netip.Addr, st *engine.Status) (Route, int) {
	rt := Route{IP: ip.String()}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	start := time.Now()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), "443"))
	if err != nil {
		rt.Error = i18n.T("нет соединения с портом 443")
		return rt, 0
	}
	defer c.Close()
	rt.Millis = max(1, time.Since(start).Milliseconds())
	rt.Via, rt.Tunnel = viaTunnel(c, st)
	code, _, err := get(ctx, c, host, "/")
	if err != nil {
		rt.Error = "HTTPS: " + err.Error()
	}
	return rt, code
}

// get выполняет один HTTPS-запрос по уже открытому соединению.
func get(ctx context.Context, c net.Conn, host, path string) (int, []byte, error) {
	if d, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(d)
	}
	t := tls.Client(c, &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}})
	if err := t.HandshakeContext(ctx); err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+path, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (wgsplit)")
	req.Close = true
	if err := req.Write(t); err != nil {
		return 0, nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(t), req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, b, nil
}

// Exit — внешний IP одного из путей.
type Exit struct {
	IP      string `json:"ip"`
	Country string `json:"country"`
	Error   string `json:"error"`
}

type Exits struct {
	Direct Exit `json:"direct"`
	Tunnel Exit `json:"tunnel"`
}

// ExitIPs узнаёт внешний IP напрямую и через туннель у страницы trace
// Cloudflare. 1.1.1.1 входит в tunnel_upstreams и поэтому всегда в туннеле.
func (a *App) ExitIPs() (*Exits, error) {
	st, err := a.running()
	if err != nil {
		return nil, err
	}
	out := &Exits{Tunnel: Exit{Error: i18n.T("туннель выключен")}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if st != nil {
			out.Tunnel = exitIP("1.1.1.1", true, st)
		}
	}()
	if st != nil && (st.Mode == config.ModeAll || st.Mode == config.ModeWestern) {
		// Сайт, который показывает адрес, сам идёт в туннель.
		out.Direct = Exit{Error: i18n.T("в этом режиме не определяется")}
	} else {
		out.Direct = exitIP("www.cloudflare.com", false, st)
	}
	<-done
	return out, nil
}

func exitIP(host string, tunnel bool, st *engine.Status) Exit {
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort(host, "443"))
	if err != nil {
		return Exit{Error: i18n.T("нет ответа")}
	}
	defer c.Close()
	if via, in := viaTunnel(c, st); in != tunnel || in && via != st.Profile {
		return Exit{Error: i18n.Sprintf("не определить: %s идёт другим путём", host)}
	}
	_, b, err := get(ctx, c, host, "/cdn-cgi/trace")
	if err != nil {
		return Exit{Error: i18n.T("нет ответа")}
	}
	var e Exit
	for _, l := range strings.Split(string(b), "\n") {
		switch k, v, _ := strings.Cut(strings.TrimSpace(l), "="); k {
		case "ip":
			e.IP = v
		case "loc":
			e.Country = v
		}
	}
	if e.IP == "" {
		e.Error = i18n.T("нет ответа")
	}
	return e
}
