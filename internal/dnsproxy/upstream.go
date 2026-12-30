package dnsproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"wgsplit/internal/i18n"

	"github.com/miekg/dns"
)

const (
	exchangeTimeout = 5 * time.Second
	hedgeDelay      = 400 * time.Millisecond
)

// Upstream — вышестоящий DNS-сервер с заранее известным IP: имя сервера
// никогда не резолвится, поэтому нет ни утечки, ни зависимости от самого себя.
type Upstream interface {
	Exchange(context.Context, *dns.Msg) (*dns.Msg, error)
	Addr() netip.Addr
	String() string
}

// ParseUpstream разбирает "схема://хост[:порт][/путь][#IP]".
func ParseUpstream(s string) (Upstream, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, i18n.Errorf("DNS-сервер %q: %w", s, err)
	}
	ports := map[string]string{"https": "443", "tls": "853", "udp": "53", "tcp": "53"}
	port, ok := ports[u.Scheme]
	if !ok || u.Hostname() == "" {
		return nil, i18n.Errorf("DNS-сервер %q: нужна схема https, tls, udp или tcp и адрес", s)
	}
	if u.Port() != "" {
		port = u.Port()
	}
	host := u.Fragment
	if host == "" {
		host = u.Hostname()
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return nil, i18n.Errorf("DNS-сервер %q: укажите IP после #, например https://dns.google/dns-query#8.8.8.8", s)
	}
	addr := net.JoinHostPort(ip.String(), port)
	base := base{ip: ip, name: u.Scheme + "://" + u.Hostname()}
	switch u.Scheme {
	case "https":
		u.Fragment = ""
		if u.Path == "" {
			u.Path = "/dns-query"
		}
		d := &net.Dialer{Timeout: exchangeTimeout}
		tr := &http.Transport{
			// Proxy намеренно не задан: переменные окружения не должны уводить DNS.
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return d.DialContext(ctx, "tcp", addr)
			},
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: exchangeTimeout,
			IdleConnTimeout:     90 * time.Second,
			MaxIdleConnsPerHost: 4,
			HTTP2:               &http.HTTP2Config{SendPingTimeout: 10 * time.Second, PingTimeout: 4 * time.Second},
		}
		return &doh{base: base, url: u.String(), tr: tr, client: &http.Client{Transport: tr}}, nil
	case "tls":
		return &stream{base: base, addr: addr, idle: make(chan *dns.Conn, 4), client: &dns.Client{
			Net: "tcp-tls", Timeout: exchangeTimeout,
			TLSConfig: &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12},
		}}, nil
	case "tcp":
		return &stream{base: base, addr: addr, idle: make(chan *dns.Conn, 4), client: &dns.Client{Net: "tcp", Timeout: exchangeTimeout}}, nil
	default:
		return &datagram{base: base, addr: addr}, nil
	}
}

type base struct {
	ip   netip.Addr
	name string
}

func (b base) Addr() netip.Addr { return b.ip }
func (b base) String() string   { return b.name }

type doh struct {
	base
	url    string
	tr     *http.Transport
	client *http.Client
}

func (d *doh) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	m := q.Copy()
	m.Id = 0
	wire, err := m.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := d.client.Do(req)
	if err != nil {
		d.tr.CloseIdleConnections()
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, err
	}
	r := new(dns.Msg)
	if err := r.Unpack(body); err != nil {
		return nil, err
	}
	r.Id = q.Id
	return r, nil
}

type stream struct {
	base
	addr   string
	client *dns.Client
	idle   chan *dns.Conn
}

func (s *stream) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	for {
		var c *dns.Conn
		reused := true
		select {
		case c = <-s.idle:
		default:
			reused = false
			var err error
			if c, err = s.client.DialContext(ctx, s.addr); err != nil {
				return nil, err
			}
		}
		r, _, err := s.client.ExchangeWithConnContext(ctx, q, c)
		if err != nil {
			c.Close()
			if reused && ctx.Err() == nil {
				continue // сервер закрыл простаивавшее соединение
			}
			return nil, err
		}
		select {
		case s.idle <- c:
		default:
			c.Close()
		}
		return r, nil
	}
}

type datagram struct {
	base
	addr string
}

func (d *datagram) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	r, _, err := (&dns.Client{Net: "udp", Timeout: 2 * time.Second}).ExchangeContext(ctx, q, d.addr)
	if err != nil || !r.Truncated {
		return r, err
	}
	r, _, err = (&dns.Client{Net: "tcp", Timeout: exchangeTimeout}).ExchangeContext(ctx, q, d.addr)
	return r, err
}

// Group опрашивает серверы по порядку: следующий подключается, если
// предыдущий ответил ошибкой или молчит дольше hedgeDelay.
type Group []Upstream

func ParseGroup(list []string) (Group, error) {
	var g Group
	for _, s := range list {
		u, err := ParseUpstream(s)
		if err != nil {
			return nil, err
		}
		g = append(g, u)
	}
	return g, nil
}

func (g Group) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	if len(g) == 0 {
		return nil, i18n.New("нет доступных DNS-серверов")
	}
	ctx, cancel := context.WithTimeout(ctx, exchangeTimeout)
	defer cancel()
	type result struct {
		r   *dns.Msg
		err error
	}
	ch := make(chan result, len(g))
	next, pending := 0, 0
	launch := func() {
		u := g[next]
		next++
		pending++
		go func() {
			r, err := u.Exchange(ctx, q.Copy())
			switch {
			case err != nil:
				err = fmt.Errorf("%s: %w", u, err)
			case r.Rcode == dns.RcodeServerFailure || r.Rcode == dns.RcodeRefused:
				err = fmt.Errorf("%s: %s", u, dns.RcodeToString[r.Rcode])
			case len(r.Question) != 1 || !strings.EqualFold(r.Question[0].Name, q.Question[0].Name) || r.Question[0].Qtype != q.Question[0].Qtype:
				err = i18n.Errorf("%s: ответ не на тот вопрос", u)
			}
			ch <- result{r, err}
		}()
	}
	launch()
	t := time.NewTicker(hedgeDelay)
	defer t.Stop()
	var errs []error
	for {
		select {
		case res := <-ch:
			if res.err == nil {
				return res.r, nil
			}
			pending--
			errs = append(errs, res.err)
			if next < len(g) {
				launch()
			} else if pending == 0 {
				return nil, errors.Join(errs...)
			}
		case <-t.C:
			if next < len(g) {
				launch()
			}
		case <-ctx.Done():
			return nil, errors.Join(append(errs, ctx.Err())...)
		}
	}
}
