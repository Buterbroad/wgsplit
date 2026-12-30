package netcfg

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"

	"wgsplit/internal/i18n"

	"golang.zx2c4.com/wireguard/tun"
)

type Interface struct {
	name       string
	Has4, Has6 bool
}

// TunName: ядро macOS разрешает только имена utunN, номер оно выбирает само.
func TunName(name string) string {
	if strings.HasPrefix(name, "utun") {
		return name
	}
	return "utun"
}

func run(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		return text, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, text)
	}
	return text, nil
}

// Configure назначает адреса теми же командами, что и wg-quick.
func Configure(_ tun.Device, name string, mtu int, addrs []netip.Addr, log *slog.Logger) (*Interface, error) {
	i := &Interface{name: name}
	v4, v6 := split(addrs)
	for _, p := range v4 {
		if _, err := run("/sbin/ifconfig", name, "inet", p.String(), p.Addr().String(), "alias"); err != nil {
			return nil, err
		}
		i.Has4 = true
	}
	for _, p := range v6 {
		if _, err := run("/sbin/ifconfig", name, "inet6", p.String(), "alias"); err != nil {
			log.Warn("IPv6 в туннеле недоступен, AAAA целевых доменов будут скрыты", "addr", p, "err", err)
			continue
		}
		i.Has6 = true
	}
	if !i.Has4 && !i.Has6 {
		return nil, i18n.New("не удалось назначить ни одного адреса")
	}
	_, err := run("/sbin/ifconfig", name, "mtu", strconv.Itoa(mtu), "up")
	return i, err
}

func family(p netip.Prefix) string {
	if p.Addr().Is4() {
		return "-inet"
	}
	return "-inet6"
}

// AddRoute добавляет маршрут и убеждается, что ядро выбирает для него туннель:
// код возврата route(8) об ошибке сообщает не всегда.
func (i *Interface) AddRoute(p netip.Prefix) error {
	out, err := run("/sbin/route", "-n", "add", family(p), p.String(), "-interface", i.name)
	got, gerr := run("/sbin/route", "-n", "get", family(p), probe(p).String())
	if gerr == nil && routeInterface(got) == i.name {
		return nil
	}
	if err == nil {
		err = i18n.Errorf("маршрут %s не ведёт в %s: %s", p, i.name, out)
	}
	return err
}

func (i *Interface) DelRoute(p netip.Prefix) error {
	out, err := run("/sbin/route", "-n", "delete", family(p), p.String(), "-interface", i.name)
	if strings.Contains(out, "not in table") {
		return nil
	}
	return err
}
