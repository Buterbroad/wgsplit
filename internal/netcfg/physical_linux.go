package netcfg

import (
	"errors"
	"net/netip"

	"wgsplit/internal/routes"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func familyOf(v6 bool) int {
	if v6 {
		return netlink.FAMILY_V6
	}
	return netlink.FAMILY_V4
}

// Gateway — маршрут по умолчанию с лучшей метрикой, не считая туннеля.
func (i *Interface) Gateway(v6 bool) (routes.Gateway, error) {
	list, err := netlink.RouteListFiltered(familyOf(v6), &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return routes.Gateway{}, err
	}
	var best *netlink.Route
	for n := range list {
		r := &list[n]
		if r.Dst != nil {
			if ones, _ := r.Dst.Mask.Size(); ones != 0 {
				continue
			}
		}
		if len(r.MultiPath) > 0 {
			r.LinkIndex, r.Gw, r.Flags = r.MultiPath[0].LinkIndex, r.MultiPath[0].Gw, r.MultiPath[0].Flags
		}
		if r.Type != unix.RTN_UNICAST || r.LinkIndex == 0 || i.link != nil && r.LinkIndex == i.link.Attrs().Index {
			continue
		}
		if best == nil || r.Priority < best.Priority {
			best = r
		}
	}
	if best == nil {
		return routes.Gateway{}, nil
	}
	l, err := netlink.LinkByIndex(best.LinkIndex)
	if err != nil {
		return routes.Gateway{}, err
	}
	g := routes.Gateway{Link: l.Attrs().Name, OnLink: best.Flags&int(netlink.FLAG_ONLINK) != 0}
	if a, ok := netip.AddrFromSlice(best.Gw); ok {
		g.Via = a.Unmap()
	}
	return g, nil
}

func viaRoute(p netip.Prefix, g routes.Gateway) (*netlink.Route, error) {
	l, err := netlink.LinkByName(g.Link)
	if err != nil {
		return nil, err
	}
	r := &netlink.Route{LinkIndex: l.Attrs().Index, Dst: ipnet(p), Protocol: routeProto}
	if g.Via.IsValid() {
		r.Gw = g.Via.AsSlice()
	} else if p.Addr().Is4() {
		r.Scope = netlink.SCOPE_LINK
	}
	if g.OnLink {
		r.Flags = int(netlink.FLAG_ONLINK)
	}
	return r, nil
}

func (i *Interface) AddVia(p netip.Prefix, g routes.Gateway) error {
	r, err := viaRoute(p, g)
	if err != nil {
		return err
	}
	// Такой же маршрут с другой метрикой ядро добавить позволило бы, и чужая
	// настройка перестала бы действовать.
	have, err := netlink.RouteListFiltered(familyOf(p.Addr().Is6()), &netlink.Route{Table: unix.RT_TABLE_MAIN, Dst: r.Dst}, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_DST)
	if err != nil {
		return err
	}
	if len(have) > 0 {
		return routes.ErrExists
	}
	if err := netlink.RouteAdd(r); errors.Is(err, unix.EEXIST) {
		return routes.ErrExists
	} else if err != nil {
		return err
	}
	return nil
}

// DelVia удаляет только маршрут с меткой wgsplit.
func (i *Interface) DelVia(p netip.Prefix, g routes.Gateway) error {
	r, err := viaRoute(p, g)
	if err != nil {
		return nil // интерфейса больше нет, а с ним и маршрута
	}
	if err := netlink.RouteDel(r); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	return nil
}

func (i *Interface) HasVia(p netip.Prefix, _ routes.Gateway) bool {
	have, err := netlink.RouteListFiltered(familyOf(p.Addr().Is6()), &netlink.Route{Table: unix.RT_TABLE_MAIN, Dst: ipnet(p)}, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_DST)
	return err != nil || len(have) > 0
}
