package routes

import (
	"cmp"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"wgsplit/internal/i18n"
)

// Gateway — обычный выход компьютера в сеть. Via пуст у каналов без шлюза, таких как PPP.
type Gateway struct {
	Via    netip.Addr `json:"via"`
	Link   string     `json:"link"`
	OnLink bool       `json:"onlink,omitempty"`
}

func (g Gateway) Valid() bool { return g.Link != "" }

func (g Gateway) String() string {
	if g.Via.IsValid() {
		return g.Via.String()
	}
	return g.Link
}

// ErrExists: такой маршрут уже есть, его создали не мы.
var ErrExists = errors.New("маршрут уже существует")

// Physical ставит маршруты мимо туннеля.
type Physical interface {
	Gateway(v6 bool) (Gateway, error)
	AddVia(netip.Prefix, Gateway) error
	DelVia(netip.Prefix, Gateway) error
	HasVia(netip.Prefix, Gateway) bool
}

const (
	// Прямой трафик не виден программе, поэтому неиспользуемый адрес
	// определяется только по времени последнего DNS-ответа.
	bypassLifetime = 24 * time.Hour
	bypassMax      = 8192
)

type hop struct {
	gw      Gateway // куда поставлен маршрут; пусто, если ещё не поставлен
	foreign bool    // маршрут чужой, удалять его нельзя
	static  bool
	expires time.Time
}

// Bypass держит маршруты, которые в режимах «весь трафик» и «западные
// ресурсы» идут мимо туннеля: сам VPN-сервер, прямой DNS, локальная сеть и
// адреса прямых сайтов.
type Bypass struct {
	os      Physical
	journal string
	log     *slog.Logger
	now     func() time.Time

	mu      sync.Mutex
	on      bool
	gw      map[bool]Gateway // v6 -> шлюз
	entries map[netip.Prefix]*hop
	dirty   bool // в журнале есть уже удалённые маршруты
}

func NewBypass(os Physical, journal string, log *slog.Logger) *Bypass {
	return &Bypass{os: os, journal: journal, log: log, now: time.Now, gw: map[bool]Gateway{}, entries: map[netip.Prefix]*hop{}}
}

type record struct {
	Prefix  netip.Prefix `json:"prefix"`
	Gateway Gateway      `json:"gateway"`
}

// RecoverBypass удаляет маршруты, оставшиеся после аварийного завершения:
// в отличие от маршрутов туннеля, они не исчезают вместе с интерфейсом.
func RecoverBypass(os_ Physical, journal string) error {
	b, err := os.ReadFile(journal)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for l := range strings.Lines(string(b)) {
		var r record
		if json.Unmarshal([]byte(l), &r) != nil || !r.Prefix.IsValid() {
			continue // строка могла записаться не до конца
		}
		if err := os_.DelVia(r.Prefix, r.Gateway); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(append(errs, os.Remove(journal))...)
}

func (b *Bypass) note(p netip.Prefix, g Gateway) {
	f, err := os.OpenFile(b.journal, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		b.log.Warn("журнал прямых маршрутов не записан", "err", err)
		return
	}
	defer f.Close()
	j, _ := json.Marshal(record{p, g})
	if _, err := f.Write(append(j, '\n')); err != nil {
		b.log.Warn("журнал прямых маршрутов не записан", "err", err)
	}
}

func (b *Bypass) install(p netip.Prefix, h *hop) error {
	g := b.gw[p.Addr().Is6()]
	if !g.Valid() {
		return i18n.New("нет обычного выхода в интернет")
	}
	b.note(p, g) // раньше маршрута: сбой между ними не оставит его без записи
	err := b.os.AddVia(p, g)
	if errors.Is(err, ErrExists) {
		h.gw, h.foreign, b.dirty = g, true, true
		return nil
	}
	if err != nil {
		b.dirty = true
		return i18n.Errorf("прямой маршрут %s: %w", p, err)
	}
	h.gw, h.foreign = g, false
	return nil
}

func (b *Bypass) uninstall(p netip.Prefix, h *hop) {
	if h.gw.Valid() && !h.foreign {
		if err := b.os.DelVia(p, h.gw); err != nil {
			b.log.Warn("не удалось удалить маршрут", "prefix", p, "err", err)
		}
		b.dirty = true
	}
	h.gw, h.foreign = Gateway{}, false
}

func (b *Bypass) gateways() (changed bool) {
	for _, v6 := range []bool{false, true} {
		g, err := b.os.Gateway(v6)
		if err != nil {
			b.log.Warn("не удалось узнать обычный шлюз", "err", err)
			continue
		}
		if g != b.gw[v6] {
			b.gw[v6], changed = g, true
		}
	}
	return changed
}

// Enable включает обход и заменяет постоянные префиксы.
func (b *Bypass) Enable(static []netip.Prefix) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.on {
		b.gateways()
		b.on = true
	}
	want := map[netip.Prefix]bool{}
	var errs []error
	for _, p := range static {
		p = p.Masked()
		want[p] = true
		h := b.entries[p]
		if h == nil {
			h = &hop{}
			b.entries[p] = h
		}
		h.static = true
		if !h.gw.Valid() && b.gw[p.Addr().Is6()].Valid() {
			if err := b.install(p, h); err != nil {
				errs = append(errs, err)
			}
		}
	}
	for p, h := range b.entries {
		if h.static && !want[p] {
			b.uninstall(p, h)
			delete(b.entries, p)
		}
	}
	b.compact()
	return errors.Join(errs...)
}

// Disable убирает все маршруты: обычный шлюз снова действует сам.
func (b *Bypass) Disable() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for p, h := range b.entries {
		b.uninstall(p, h)
	}
	clear(b.entries)
	clear(b.gw)
	b.on = false
	b.compact()
}

// Ensure пускает адреса мимо туннеля. Возвращает адреса, для которых это удалось.
func (b *Bypass) Ensure(addrs []netip.Addr) ([]netip.Addr, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.on {
		return addrs, nil
	}
	var ok []netip.Addr
	var errs []error
	for _, a := range addrs {
		p := netip.PrefixFrom(a, a.BitLen())
		h := b.entries[p]
		if h == nil {
			if len(b.entries) >= bypassMax {
				b.evict()
			}
			h = &hop{}
			b.entries[p] = h
		}
		h.expires = b.now().Add(bypassLifetime)
		if !h.gw.Valid() {
			if err := b.install(p, h); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		ok = append(ok, a)
	}
	return ok, errors.Join(errs...)
}

// Forget убирает адреса сайтов, оставляя постоянные маршруты.
func (b *Bypass) Forget() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for p, h := range b.entries {
		if !h.static {
			b.uninstall(p, h)
			delete(b.entries, p)
		}
	}
	b.compact()
}

// Release возвращает адреса в туннель: на одном адресе CDN могут жить и прямой,
// и заворачиваемый сайт.
func (b *Bypass) Release(addrs []netip.Addr) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, a := range addrs {
		p := netip.PrefixFrom(a, a.BitLen())
		if h := b.entries[p]; h != nil && !h.static {
			b.uninstall(p, h)
			delete(b.entries, p)
		}
	}
}

// evict освобождает место, удаляя самые давние адреса.
func (b *Bypass) evict() {
	var old []netip.Prefix
	for p, h := range b.entries {
		if !h.static {
			old = append(old, p)
		}
	}
	slices.SortFunc(old, func(x, y netip.Prefix) int { return b.entries[x].expires.Compare(b.entries[y].expires) })
	for _, p := range old[:min(len(old), bypassMax/8)] {
		b.uninstall(p, b.entries[p])
		delete(b.entries, p)
	}
}

// Tick следит за сменой сети и удаляет устаревшие адреса.
func (b *Bypass) Tick() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.on {
		return
	}
	now := b.now()
	for p, h := range b.entries {
		if !h.static && now.After(h.expires) {
			b.uninstall(p, h)
			delete(b.entries, p)
		}
	}
	changed := b.gateways()
	if !changed {
		// Шлюз мог остаться прежним, а маршруты пропасть вместе с отключённым кабелем.
		for _, p := range slices.SortedFunc(maps.Keys(b.entries), func(x, y netip.Prefix) int {
			return cmp.Or(y.Bits()-x.Bits(), x.Addr().Compare(y.Addr()))
		}) {
			if h := b.entries[p]; h.static && h.gw.Valid() && !h.foreign {
				changed = !b.os.HasVia(p, h.gw)
				break
			}
		}
	}
	if changed {
		b.log.Info("сеть изменилась, прямые маршруты ставятся заново", "ipv4", b.gw[false].String(), "ipv6", b.gw[true].String())
		failed := 0
		var last error
		for p, h := range b.entries {
			b.uninstall(p, h)
			if b.gw[p.Addr().Is6()].Valid() {
				if err := b.install(p, h); err != nil {
					failed, last = failed+1, err
				}
			}
		}
		if failed > 0 {
			b.log.Warn("часть прямых маршрутов не поставлена", "count", failed, "err", last)
		}
	}
	b.compact()
}

// compact переписывает журнал, когда в нём накопилось лишнее.
func (b *Bypass) compact() {
	if !b.dirty {
		return
	}
	b.dirty = false
	var out []byte
	for p, h := range b.entries {
		if h.gw.Valid() && !h.foreign {
			j, _ := json.Marshal(record{p, h.gw})
			out = append(append(out, j...), '\n')
		}
	}
	var err error
	if len(out) == 0 {
		if err = os.Remove(b.journal); errors.Is(err, fs.ErrNotExist) {
			err = nil
		}
	} else {
		tmp := b.journal + ".tmp"
		if err = os.WriteFile(tmp, out, 0o600); err == nil {
			err = os.Rename(tmp, b.journal)
		}
	}
	if err != nil {
		b.log.Warn("журнал прямых маршрутов не записан", "err", err)
	}
}

// Len — число адресов, идущих мимо туннеля.
func (b *Bypass) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, h := range b.entries {
		if !h.static {
			n++
		}
	}
	return n
}
