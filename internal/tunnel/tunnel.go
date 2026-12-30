// Package tunnel поднимает WireGuard или AmneziaWG в userspace и считает
// трафик по адресам назначения.
package tunnel

import (
	"bufio"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"wgsplit/internal/i18n"
	"wgsplit/internal/wgconf"
)

type stat struct {
	last   atomic.Int64
	tx, rx atomic.Uint64
}

// tracked перехватывает пакеты между ОС и WireGuard, чтобы не удалять
// маршруты, по которым ещё идут соединения.
type tracked struct {
	tun.Device
	mu    sync.RWMutex
	stats map[netip.Addr]*stat
	guard atomic.Pointer[[]netip.Addr] // адреса WireGuard-серверов
	nat   []alias                      // задаётся до включения туннеля

	ready  atomic.Bool // туннель разрешено включать
	events chan tun.Event
}

func track(d tun.Device) *tracked {
	t := &tracked{Device: d, stats: map[netip.Addr]*stat{}, events: make(chan tun.Event)}
	go t.forward()
	return t
}

func (t *tracked) Events() <-chan tun.Event { return t.events }

// forward придерживает событие «интерфейс поднят» до вызова Up. WireGuard по
// нему включается сам, а маршрута к серверу мимо других туннелей в этот момент
// ещё нет: первое рукопожатие терялось бы, а повтор идёт только через 5 секунд.
func (t *tracked) forward() {
	defer close(t.events)
	for e := range t.Device.Events() {
		if !t.ready.Load() {
			e &^= tun.EventUp
		}
		if e != 0 {
			t.events <- e
		}
	}
}

// loops: пакет к самому серверу попал в туннель. Отправить его значило бы
// зашифровать уже зашифрованное и зациклиться.
func (t *tracked) loops(pkt []byte) bool {
	g := t.guard.Load()
	if g == nil {
		return false
	}
	a, ok := addrOf(pkt, true)
	return ok && slices.Contains(*g, a)
}

func addrOf(pkt []byte, dst bool) (netip.Addr, bool) {
	if len(pkt) < 20 {
		return netip.Addr{}, false
	}
	switch pkt[0] >> 4 {
	case 4:
		if dst {
			return netip.AddrFrom4([4]byte(pkt[16:20])), true
		}
		return netip.AddrFrom4([4]byte(pkt[12:16])), true
	case 6:
		if len(pkt) < 40 {
			return netip.Addr{}, false
		}
		if dst {
			return netip.AddrFrom16([16]byte(pkt[24:40])), true
		}
		return netip.AddrFrom16([16]byte(pkt[8:24])), true
	}
	return netip.Addr{}, false
}

func (t *tracked) account(pkt []byte, out bool, now int64) {
	a, ok := addrOf(pkt, out)
	if !ok {
		return
	}
	if s := t.stats[a]; s != nil {
		s.last.Store(now)
		if out {
			s.tx.Add(uint64(len(pkt)))
		} else {
			s.rx.Add(uint64(len(pkt)))
		}
	}
}

func (t *tracked) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.Device.Read(bufs, sizes, offset)
	now := time.Now().UnixNano()
	t.mu.RLock()
	for i := 0; i < n; i++ {
		pkt := bufs[i][offset : offset+sizes[i]]
		if t.loops(pkt) {
			sizes[i] = 0 // такие пакеты WireGuard пропускает
			continue
		}
		t.account(pkt, true, now)
		t.outgoing(pkt)
	}
	t.mu.RUnlock()
	return n, err
}

func (t *tracked) Write(bufs [][]byte, offset int) (int, error) {
	now := time.Now().UnixNano()
	t.mu.RLock()
	for _, b := range bufs {
		t.account(b[offset:], false, now)
		t.incoming(b[offset:])
	}
	t.mu.RUnlock()
	return t.Device.Write(bufs, offset)
}

type Tunnel struct {
	conf  *wgconf.Config
	dev   engine
	track *tracked
	raw   tun.Device
	name  string
	exit  *wgconf.Peer
}

// Create создаёт TUN-интерфейс и передаёт WireGuard ключи, но не включает его.
// resolve превращает host:port в ip:port.
func Create(name string, c *wgconf.Config, log *slog.Logger, resolve func(string) (netip.AddrPort, error)) (*Tunnel, error) {
	raw, err := tun.CreateTUN(name, c.MTU)
	if err != nil {
		return nil, i18n.Errorf("создание TUN-интерфейса: %w", err)
	}
	real, err := raw.Name()
	if err != nil {
		raw.Close()
		return nil, err
	}
	tr := track(raw)
	t := &Tunnel{conf: c, track: tr, raw: raw, name: real, exit: &c.Peers[c.ExitPeer()]}
	t.dev = newEngine(c.Amnezia(), tr, log)

	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", c.PrivateKey)
	// ListenPort из конфига не используется: клиенту подходит любой свободный
	// порт, а одинаковый в нескольких конфигах не дал бы поднять их вместе.
	if c.FwMark > 0 {
		fmt.Fprintf(&b, "fwmark=%d\n", c.FwMark)
	}
	for _, l := range c.Params {
		b.WriteString(l + "\n")
	}
	for _, p := range c.Peers {
		fmt.Fprintf(&b, "public_key=%s\n", p.PublicKey)
		if p.PresharedKey != "" {
			fmt.Fprintf(&b, "preshared_key=%s\n", p.PresharedKey)
		}
		if p.Endpoint != "" {
			ep, err := resolve(p.Endpoint)
			if err != nil {
				t.Close()
				return nil, fmt.Errorf("endpoint %s: %w", p.Endpoint, err)
			}
			fmt.Fprintf(&b, "endpoint=%s\n", ep)
		}
		if p.Keepalive != "" {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%s\n", p.Keepalive)
		}
		for _, a := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", a)
		}
	}
	if err := t.dev.IpcSet(b.String()); err != nil {
		t.Close()
		return nil, i18n.Errorf("настройка %s: %w", c.Protocol(), err)
	}
	return t, nil
}

func (t *Tunnel) Up() error {
	t.track.ready.Store(true)
	return t.dev.Up()
}

func (t *Tunnel) Close()                { t.dev.Close() }
func (t *Tunnel) Done() <-chan struct{} { return t.dev.Wait() }
func (t *Tunnel) Name() string          { return t.name }
func (t *Tunnel) Raw() tun.Device       { return t.raw }

// Guard не пускает в туннель пакеты к самим WireGuard-серверам.
func (t *Tunnel) Guard(servers []netip.Addr) { t.track.guard.Store(&servers) }

// Alias подменяет адрес из конфига на local. Вызывается до Up.
func (t *Tunnel) Alias(local, conf netip.Addr) { t.track.nat = append(t.track.nat, alias{local, conf}) }

func (t *Tunnel) SetEndpoint(pubHex string, ep netip.AddrPort) error {
	return t.dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n", pubHex, ep))
}

// inConfig: префикс уже покрыт AllowedIPs из .conf, менять пир не нужно.
func (t *Tunnel) inConfig(p netip.Prefix) bool {
	for _, a := range t.exit.AllowedIPs {
		if a.Bits() <= p.Bits() && a.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

func (t *Tunnel) AllowIP(p netip.Prefix) error {
	if t.inConfig(p) {
		return nil
	}
	return t.dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nallowed_ip=%s\n", t.exit.PublicKey, p))
}

func (t *Tunnel) DisallowIP(p netip.Prefix) error {
	if t.inConfig(p) {
		return nil
	}
	return t.dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nallowed_ip=-%s\n", t.exit.PublicKey, p))
}

func (t *Tunnel) Track(a netip.Addr) {
	t.track.mu.Lock()
	defer t.track.mu.Unlock()
	if t.track.stats[a] == nil {
		t.track.stats[a] = &stat{}
	}
}

func (t *Tunnel) Untrack(a netip.Addr) {
	t.track.mu.Lock()
	delete(t.track.stats, a)
	t.track.mu.Unlock()
}

// Usage возвращает время последнего пакета и счётчики для адреса.
func (t *Tunnel) Usage(a netip.Addr) (last time.Time, tx, rx uint64) {
	t.track.mu.RLock()
	defer t.track.mu.RUnlock()
	if s := t.track.stats[a]; s != nil {
		if n := s.last.Load(); n > 0 {
			last = time.Unix(0, n)
		}
		return last, s.tx.Load(), s.rx.Load()
	}
	return
}

type PeerStatus struct {
	PublicKey     string    `json:"public_key"` // hex
	Endpoint      string    `json:"endpoint"`
	LastHandshake time.Time `json:"last_handshake"`
	TxBytes       uint64    `json:"tx_bytes"`
	RxBytes       uint64    `json:"rx_bytes"`
}

func (t *Tunnel) Peers() ([]PeerStatus, error) {
	s, err := t.dev.IpcGet()
	if err != nil {
		return nil, err
	}
	var out []PeerStatus
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		if k == "public_key" {
			out = append(out, PeerStatus{PublicKey: v})
			continue
		}
		if len(out) == 0 {
			continue
		}
		p := &out[len(out)-1]
		switch k {
		case "endpoint":
			p.Endpoint = v
		case "last_handshake_time_sec":
			if n, _ := strconv.ParseInt(v, 10, 64); n > 0 {
				p.LastHandshake = time.Unix(n, 0)
			}
		case "tx_bytes":
			p.TxBytes, _ = strconv.ParseUint(v, 10, 64)
		case "rx_bytes":
			p.RxBytes, _ = strconv.ParseUint(v, 10, 64)
		}
	}
	return out, sc.Err()
}
