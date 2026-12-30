package engine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"wgsplit/internal/i18n"
)

const maxListPrefixes = 4096

// parsePrefixList извлекает IP и подсети из JSON любой структуры или из
// текста по одной записи в строке. Слишком широкие и частные подсети
// отбрасываются: внешний список не должен захватить чужой трафик.
func parsePrefixList(b []byte) ([]netip.Prefix, error) {
	var out []netip.Prefix
	add := func(s string) {
		s = strings.TrimSpace(s)
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		minBits := 16
		if p.Addr().Is6() {
			minBits = 32
		}
		if a := p.Addr(); p.Bits() >= minBits && a.IsGlobalUnicast() && !a.IsPrivate() {
			out = append(out, p.Masked())
		}
	}
	var v any
	if json.Unmarshal(b, &v) == nil {
		var walk func(any)
		walk = func(v any) {
			switch t := v.(type) {
			case string:
				add(t)
			case []any:
				for _, x := range t {
					walk(x)
				}
			case map[string]any:
				for _, x := range t {
					walk(x)
				}
			}
		}
		walk(v)
	} else {
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			line, _, _ := strings.Cut(sc.Text(), "#")
			add(line)
		}
	}
	if len(out) == 0 {
		return nil, i18n.New("в списке нет подсетей")
	}
	if len(out) > maxListPrefixes {
		return nil, i18n.Errorf("в списке больше %d подсетей", maxListPrefixes)
	}
	return out, nil
}

// fetch скачивает список. Имя резолвится через собственный прокси, поэтому
// соединение с целевым доменом само идёт в туннель.
func (e *Engine) fetch(ctx context.Context, url string, limit int64) ([]byte, error) {
	d := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := e.dns.Lookup(ctx, host)
			if err != nil {
				return nil, err
			}
			var errs []error
			for _, ip := range ips {
				c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return c, nil
				}
				errs = append(errs, err)
			}
			return nil, errors.Join(errs...)
		},
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "wgsplit")
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}
