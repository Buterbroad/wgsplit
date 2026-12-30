package netcfg

import (
	"errors"
	"log/slog"
	"net/netip"
	"time"

	"wgsplit/internal/i18n"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type Interface struct {
	luid       winipcfg.LUID
	Has4, Has6 bool
}

// Configure назначает адреса /32 и /128, MTU и метрику через IP Helper API.
func Configure(dev tun.Device, _ string, mtu int, addrs []netip.Addr, log *slog.Logger) (*Interface, error) {
	nt, ok := dev.(*tun.NativeTun)
	if !ok {
		return nil, i18n.New("неизвестный тип TUN-интерфейса")
	}
	i := &Interface{luid: winipcfg.LUID(nt.LUID())}
	v4, v6 := split(addrs)
	if len(v4) > 0 {
		if err := i.setFamily(windows.AF_INET, v4, mtu); err != nil {
			return nil, i18n.Errorf("настройка IPv4: %w", err)
		}
		i.Has4 = true
	}
	if len(v6) > 0 {
		if err := i.setFamily(windows.AF_INET6, v6, mtu); err != nil {
			log.Warn("IPv6 в туннеле недоступен, AAAA целевых доменов будут скрыты", "err", err)
		} else {
			i.Has6 = true
		}
	}
	if !i.Has4 && !i.Has6 {
		return nil, i18n.New("не удалось назначить ни одного адреса")
	}
	return i, nil
}

func (i *Interface) setFamily(family winipcfg.AddressFamily, addrs []netip.Prefix, mtu int) error {
	var err error
	// Сразу после создания адаптера или загрузки ОС стек может быть не готов.
	for range 15 {
		if err = i.trySetFamily(family, addrs, mtu); !errors.Is(err, windows.ERROR_NOT_FOUND) {
			return err
		}
		time.Sleep(time.Second)
	}
	return err
}

func (i *Interface) trySetFamily(family winipcfg.AddressFamily, addrs []netip.Prefix, mtu int) error {
	row, err := i.luid.IPInterface(family)
	if err != nil {
		return err
	}
	row.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	row.DadTransmits = 0
	row.ManagedAddressConfigurationSupported = false
	row.OtherStatefulConfigurationSupported = false
	row.NLMTU = uint32(mtu)
	row.UseAutomaticMetric = false
	row.Metric = 5
	if err := row.Set(); err != nil {
		return err
	}
	return i.luid.SetIPAddressesForFamily(family, addrs)
}

func nextHop(p netip.Prefix) netip.Addr {
	if p.Addr().Is4() {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}

func (i *Interface) AddRoute(p netip.Prefix) error {
	err := i.luid.AddRoute(p, nextHop(p), 0)
	if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return nil // такой маршрут уже есть именно на нашем интерфейсе
	}
	return err
}

func (i *Interface) DelRoute(p netip.Prefix) error {
	if err := i.luid.DeleteRoute(p, nextHop(p)); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
		return err
	}
	return nil
}

// TunName: имя интерфейса из rules.yaml подходит как есть.
func TunName(name string) string { return name }
