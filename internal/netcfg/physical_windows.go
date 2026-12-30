package netcfg

import (
	"errors"
	"net/netip"
	"strconv"

	"wgsplit/internal/routes"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func familyOf(v6 bool) winipcfg.AddressFamily {
	if v6 {
		return windows.AF_INET6
	}
	return windows.AF_INET
}

// Gateway — маршрут по умолчанию с лучшей суммарной метрикой, не считая туннеля.
func (i *Interface) Gateway(v6 bool) (routes.Gateway, error) {
	rows, err := winipcfg.GetIPForwardTable2(familyOf(v6))
	if err != nil {
		return routes.Gateway{}, err
	}
	var g routes.Gateway
	best := ^uint32(0)
	for n := range rows {
		r := &rows[n]
		if r.DestinationPrefix.PrefixLength != 0 || r.InterfaceLUID == i.luid {
			continue
		}
		ifrow, err := r.InterfaceLUID.Interface()
		if err != nil || ifrow.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		ip, err := r.InterfaceLUID.IPInterface(familyOf(v6))
		if err != nil {
			continue
		}
		if m := r.Metric + ip.Metric; m < best {
			best = m
			g = routes.Gateway{Link: strconv.FormatUint(uint64(r.InterfaceLUID), 10)}
			if a := r.NextHop.Addr(); a.IsValid() && !a.IsUnspecified() {
				g.Via = a.WithZone("")
			}
		}
	}
	return g, nil
}

func hop(p netip.Prefix, g routes.Gateway) (winipcfg.LUID, netip.Addr, error) {
	n, err := strconv.ParseUint(g.Link, 10, 64)
	if !g.Via.IsValid() {
		return winipcfg.LUID(n), nextHop(p), err
	}
	return winipcfg.LUID(n), g.Via, err
}

// exists: одинаковые маршруты на разных интерфейсах Windows разрешает, поэтому
// чужую настройку нужно искать самим.
func exists(p netip.Prefix, only winipcfg.LUID) (bool, error) {
	rows, err := winipcfg.GetIPForwardTable2(familyOf(p.Addr().Is6()))
	if err != nil {
		return false, err
	}
	for n := range rows {
		if rows[n].DestinationPrefix.Prefix() == p && (only == 0 || rows[n].InterfaceLUID == only) {
			return true, nil
		}
	}
	return false, nil
}

func (i *Interface) AddVia(p netip.Prefix, g routes.Gateway) error {
	luid, via, err := hop(p, g)
	if err != nil {
		return err
	}
	if !p.IsSingleIP() {
		if have, err := exists(p, 0); err != nil {
			return err
		} else if have {
			return routes.ErrExists
		}
	}
	if err := luid.AddRoute(p, via, 0); errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return routes.ErrExists
	} else if err != nil {
		return err
	}
	return nil
}

func (i *Interface) DelVia(p netip.Prefix, g routes.Gateway) error {
	luid, via, err := hop(p, g)
	if err != nil {
		return err
	}
	if err := luid.DeleteRoute(p, via); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return err
	}
	return nil
}

func (i *Interface) HasVia(p netip.Prefix, g routes.Gateway) bool {
	luid, _, err := hop(p, g)
	if err != nil {
		return true
	}
	have, err := exists(p, luid)
	return err != nil || have
}
