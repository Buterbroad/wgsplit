package netcfg

import (
	"errors"
	"log/slog"
	"net"
	"net/netip"

	"wgsplit/internal/i18n"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// routeProto помечает маршруты wgsplit: видно в `ip route show proto 151`.
const routeProto = 151

type Interface struct {
	link       netlink.Link
	Has4, Has6 bool
}

func ipnet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// Configure назначает адреса с маской /32 и /128, чтобы ядро не создало
// маршрут на подсеть, и включает интерфейс.
func Configure(_ tun.Device, name string, _ int, addrs []netip.Addr, log *slog.Logger) (*Interface, error) {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return nil, err
	}
	i := &Interface{link: link}
	v4, v6 := split(addrs)
	for _, p := range v4 {
		if err := netlink.AddrAdd(link, &netlink.Addr{IPNet: ipnet(p)}); err != nil {
			return nil, i18n.Errorf("адрес %s: %w", p, err)
		}
		i.Has4 = true
	}
	for _, p := range v6 {
		if err := netlink.AddrAdd(link, &netlink.Addr{IPNet: ipnet(p), Flags: unix.IFA_F_NODAD}); err != nil {
			log.Warn("IPv6 в туннеле недоступен, AAAA целевых доменов будут скрыты", "addr", p, "err", err)
			continue
		}
		i.Has6 = true
	}
	if !i.Has4 && !i.Has6 {
		return nil, i18n.New("не удалось назначить ни одного адреса")
	}
	return i, netlink.LinkSetUp(link)
}

func (i *Interface) route(p netip.Prefix) *netlink.Route {
	r := &netlink.Route{LinkIndex: i.link.Attrs().Index, Dst: ipnet(p), Protocol: routeProto}
	if p.Addr().Is4() {
		r.Scope = netlink.SCOPE_LINK
	}
	return r
}

func (i *Interface) AddRoute(p netip.Prefix) error { return netlink.RouteAdd(i.route(p)) }

func (i *Interface) DelRoute(p netip.Prefix) error {
	if err := netlink.RouteDel(i.route(p)); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	return nil
}

// TunName: имя интерфейса из rules.yaml подходит как есть.
func TunName(name string) string { return name }
