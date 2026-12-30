package netcfg

import (
	"net/netip"
	"strings"

	"wgsplit/internal/routes"
)

// Gateway читает таблицу маршрутов так же, как wg-quick: `route get default`
// после включения туннеля показал бы уже его.
func (i *Interface) Gateway(v6 bool) (routes.Gateway, error) {
	f := "inet"
	if v6 {
		f = "inet6"
	}
	out, err := run("/usr/sbin/netstat", "-nr", "-f", f)
	if err != nil {
		return routes.Gateway{}, err
	}
	return defaultGateway(out, i.name), nil
}

func hop(g routes.Gateway) []string {
	if g.Via.IsValid() {
		return []string{"-gateway", g.Via.String()}
	}
	return []string{"-interface", g.Link}
}

func (i *Interface) AddVia(p netip.Prefix, g routes.Gateway) error {
	out, err := run("/sbin/route", append([]string{"-n", "add", family(p), p.String()}, hop(g)...)...)
	if strings.Contains(out, "File exists") {
		return routes.ErrExists
	}
	return err
}

func (i *Interface) DelVia(p netip.Prefix, g routes.Gateway) error {
	out, err := run("/sbin/route", append([]string{"-n", "delete", family(p), p.String()}, hop(g)...)...)
	if strings.Contains(out, "not in table") {
		return nil
	}
	return err
}

func (i *Interface) HasVia(p netip.Prefix, g routes.Gateway) bool {
	if !p.IsSingleIP() {
		return true // адрес подсети может принадлежать более точному маршруту
	}
	out, err := run("/sbin/route", "-n", "get", family(p), p.Addr().String())
	if err != nil {
		return false
	}
	return routeInterface(out) == g.Link && (!g.Via.IsValid() || routeGateway(out) == g.Via.String())
}
