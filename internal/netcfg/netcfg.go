// Package netcfg настраивает TUN-интерфейс и маршруты средствами ОС.
package netcfg

import (
	"net/netip"
	"strings"

	"wgsplit/internal/routes"
)

// physical отвечает за маршруты мимо туннеля, через обычный шлюз компьютера.
var _ routes.Physical = (*Interface)(nil)

func split(addrs []netip.Addr) (v4, v6 []netip.Prefix) {
	for _, a := range addrs {
		p := netip.PrefixFrom(a, a.BitLen())
		if a.Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return
}

// routeInterface достаёт имя интерфейса из вывода `route -n get` в macOS.
func routeInterface(out string) string {
	for l := range strings.Lines(out) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "interface:"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// defaultGateway достаёт обычный маршрут по умолчанию из `netstat -nr` в macOS.
// Маршруты с флагом I привязаны к своему интерфейсу и общими не являются.
func defaultGateway(out, tun string) routes.Gateway {
	for l := range strings.Lines(out) {
		f := strings.Fields(l)
		if len(f) < 4 || f[0] != "default" || f[3] == tun || strings.Contains(f[2], "I") {
			continue
		}
		g := routes.Gateway{Link: f[3]}
		if a, err := netip.ParseAddr(f[1]); err == nil {
			g.Via = a
		}
		return g
	}
	return routes.Gateway{}
}

// routeGateway достаёт шлюз из вывода `route -n get` в macOS.
func routeGateway(out string) string {
	for l := range strings.Lines(out) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "gateway:"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// probe — адрес для проверки маршрута в macOS: route(8) понимает 0.0.0.0 и ::
// как маршрут по умолчанию, поэтому половины адресного пространства
// проверяются по адресу внутри них.
func probe(p netip.Prefix) netip.Addr {
	if p.Bits() == 1 {
		for _, a := range []string{"126.255.255.254", "192.0.2.1", "2001:db8::1", "9000::1"} {
			if a := netip.MustParseAddr(a); p.Contains(a) {
				return a
			}
		}
	}
	return p.Addr()
}
