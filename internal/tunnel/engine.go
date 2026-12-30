package tunnel

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"

	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"wgsplit/internal/i18n"
	"wgsplit/internal/wgconf"
)

// engine — общее у wireguard-go и amneziawg-go.
type engine interface {
	IpcSet(string) error
	IpcGet() (string, error)
	Up() error
	Close()
	Wait() chan struct{}
}

// newEngine: обычные конфиги обслуживает исходный wireguard-go, конфиги с
// параметрами AmneziaWG — его ветка amneziawg-go.
func newEngine(amnezia bool, d tun.Device, log *slog.Logger) engine {
	verbose := func(f string, a ...any) { log.Debug("wireguard: " + fmt.Sprintf(f, a...)) }
	fail := func(f string, a ...any) { log.Warn("wireguard: " + fmt.Sprintf(f, a...)) }
	if amnezia {
		return awgdevice.NewDevice(newAWGTun(d), awgconn.NewDefaultBind(), &awgdevice.Logger{Verbosef: verbose, Errorf: fail})
	}
	return device.NewDevice(d, conn.NewDefaultBind(), &device.Logger{Verbosef: verbose, Errorf: fail})
}

// awgTun приводит TUN из wireguard-go к одноимённому интерфейсу amneziawg-go.
// Интерфейс ОС в обоих случаях создаёт и настраивает один и тот же код.
type awgTun struct {
	tun.Device
	events chan awgtun.Event
}

func newAWGTun(d tun.Device) *awgTun {
	t := &awgTun{Device: d, events: make(chan awgtun.Event, 5)}
	go func() {
		defer close(t.events)
		for e := range d.Events() {
			t.events <- awgtun.Event(e)
		}
	}()
	return t
}

func (t *awgTun) Events() <-chan awgtun.Event { return t.events }

func (t *awgTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.Device.Read(bufs, sizes, offset)
	if errors.Is(err, tun.ErrTooManySegments) {
		err = awgtun.ErrTooManySegments // иначе движок счёл бы ошибку неустранимой
	}
	return n, err
}

// Validate проверяет параметры AmneziaWG самим движком, без сети и прав root.
func Validate(c *wgconf.Config) error {
	if !c.Amnezia() {
		return nil
	}
	d := newEngine(true, newIdleTun(), slog.New(slog.DiscardHandler))
	defer d.Close()
	if err := d.IpcSet(strings.Join(c.Params, "\n") + "\n"); err != nil {
		return i18n.Errorf("параметры %s: %w", c.Protocol(), err)
	}
	return nil
}

// idleTun — TUN, через который не идут пакеты.
type idleTun struct {
	events chan tun.Event
	closed chan struct{}
	once   sync.Once
}

func newIdleTun() *idleTun {
	return &idleTun{events: make(chan tun.Event), closed: make(chan struct{})}
}

func (t *idleTun) Read([][]byte, []int, int) (int, error) { <-t.closed; return 0, os.ErrClosed }
func (t *idleTun) Write(b [][]byte, _ int) (int, error)   { return len(b), nil }
func (t *idleTun) File() *os.File                         { return nil }
func (t *idleTun) MTU() (int, error)                      { return 1280, nil }
func (t *idleTun) Name() (string, error)                  { return "idle", nil }
func (t *idleTun) Events() <-chan tun.Event               { return t.events }
func (t *idleTun) BatchSize() int                         { return 1 }
func (t *idleTun) Close() error {
	t.once.Do(func() { close(t.closed); close(t.events) })
	return nil
}
