// Package base — справочник сервисов и адресов: домены из
// v2fly/domain-list-community, адреса стран из ipverse/country-ip-blocks и
// подсети Telegram. Снимок встроен в программу, свежая копия лежит в каталоге
// состояния.
package base

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"wgsplit/internal/config"
	"wgsplit/internal/country"
	"wgsplit/internal/i18n"
)

//go:embed data/*.gz
var data embed.FS

type Kind int

// Номера совпадают с типами правил в исходной базе.
const (
	Keyword Kind = iota
	Regexp
	Domain // домен и все поддомены
	Full   // только сам домен
)

type Rule struct {
	Kind  Kind
	Value string
}

func (r Rule) String() string {
	switch r.Kind {
	case Keyword:
		return "keyword:" + r.Value
	case Regexp:
		return "regexp:" + r.Value
	case Full:
		return r.Value
	}
	return "*." + r.Value
}

type Base struct {
	lists map[string][]byte // имя -> неразобранная запись
	nets  map[string][]netip.Prefix
	Date  time.Time // время загрузки; пусто у встроенного снимка

	// Стран больше двухсот, а нужны единицы: каждая разбирается по требованию.
	geoMu sync.Mutex
	geo   map[string]*Ranges
	fresh map[string][]byte // скачанные страны; остальные берутся из встроенного снимка
}

const (
	dlcURL  = "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat"
	geoURL  = "https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/"
	telgURL = "https://core.telegram.org/resources/cidr.txt"
)

var names = []string{"dlc.dat", "telegram.txt"}

// national — списки базы с сайтами страны вне её национальной зоны.
var national = map[string]string{"ru": "category-ru", "cn": "cn", "ir": "category-ir"}

// builtinGeo — встроенные адреса всех стран: строка «@код», за ней подсети.
var builtinGeo = sync.OnceValue(func() map[string][]byte {
	out := map[string][]byte{}
	b, err := builtin("geo.txt")
	if err != nil {
		return out // проверяется тестом: снимок лежит внутри программы
	}
	for part := range bytes.SplitSeq(b, []byte("@")) {
		if code, list, ok := bytes.Cut(part, []byte("\n")); ok {
			out[string(code)] = list
		}
	}
	return out
})

func builtin(name string) ([]byte, error) {
	b, err := data.ReadFile("data/" + name + ".gz")
	if err != nil {
		return nil, err
	}
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func file(dir, name string) string { return filepath.Join(dir, "base-"+name) }

func parse(files map[string][]byte) (*Base, error) {
	b := &Base{geo: map[string]*Ranges{}, fresh: map[string][]byte{}, nets: map[string][]netip.Prefix{}}
	var err error
	if b.lists, err = index(files["dlc.dat"]); err != nil {
		return nil, err
	}
	for _, need := range []string{"category-ru", "geolocation-!cn"} {
		if len(b.Rules(need)) == 0 {
			return nil, i18n.New("база сервисов повреждена")
		}
	}
	if b.nets["telegram"] = prefixes(files["telegram.txt"]); len(b.nets["telegram"]) == 0 {
		return nil, i18n.New("база сервисов повреждена")
	}
	return b, nil
}

var (
	mu     sync.Mutex
	cached *Base
	cacheK string
)

// Open возвращает скачанную базу, а если её нет или она повреждена — встроенную.
func Open(dir string) (*Base, error) {
	mu.Lock()
	defer mu.Unlock()
	st, serr := os.Stat(file(dir, "dlc.dat"))
	key := dir
	if serr == nil {
		key += st.ModTime().String()
	}
	if cached != nil && cacheK == key {
		return cached, nil
	}
	if serr == nil {
		files := map[string][]byte{}
		var err error
		for _, n := range names {
			if files[n], err = os.ReadFile(file(dir, n)); err != nil {
				break
			}
		}
		if err == nil {
			if b, err := parse(files); err == nil {
				b.Date = st.ModTime()
				for _, c := range country.Codes() {
					if list, err := os.ReadFile(file(dir, c+".txt")); err == nil {
						b.fresh[c] = list
					}
				}
				cached, cacheK = b, key
				return b, nil
			}
		}
	}
	files := map[string][]byte{}
	for _, n := range names {
		b, err := builtin(n)
		if err != nil {
			return nil, err
		}
		files[n] = b
	}
	b, err := parse(files)
	if err == nil {
		cached, cacheK = b, key
	}
	return b, err
}

// geoList достаёт подсети страны из ответа ipverse.
func geoList(b []byte) ([]byte, error) {
	var x struct {
		Prefixes struct {
			V4 []string `json:"ipv4"`
			V6 []string `json:"ipv6"`
		} `json:"prefixes"`
	}
	if err := json.Unmarshal(b, &x); err != nil {
		return nil, err
	}
	out := []byte(strings.Join(slices.Concat(x.Prefixes.V4, x.Prefixes.V6), "\n") + "\n")
	if len(prefixes(out)) == 0 {
		return nil, i18n.New("база сервисов повреждена")
	}
	return out, nil
}

// Update скачивает сервисы и адреса нужных стран и заменяет файлы, только если
// все они годны.
func Update(ctx context.Context, dir string, countries []string, fetch func(context.Context, string) ([]byte, error)) error {
	files := map[string][]byte{}
	var err error
	if files["dlc.dat"], err = fetch(ctx, dlcURL); err != nil {
		return err
	}
	sum, err := fetch(ctx, dlcURL+".sha256sum")
	if err != nil {
		return err
	}
	have := sha256.Sum256(files["dlc.dat"])
	if want, _, _ := strings.Cut(strings.TrimSpace(string(sum)), " "); want != hex.EncodeToString(have[:]) {
		return i18n.New("контрольная сумма базы сервисов не совпала")
	}
	geo := map[string][]byte{}
	for _, c := range countries {
		b, err := fetch(ctx, geoURL+c+"/aggregated.json")
		if err != nil {
			return err
		}
		if geo[c], err = geoList(b); err != nil {
			return i18n.Errorf("адреса страны %s: %w", c, err)
		}
	}
	if files["telegram.txt"], err = fetch(ctx, telgURL); err != nil {
		return err
	}
	if _, err := parse(files); err != nil {
		return err
	}
	// Резко похудевший список — признак сбоя у источника, а не обновления.
	old, err := Open(dir)
	if err != nil {
		return err
	}
	for c, list := range geo {
		if was := old.Geo(c).Len(); was >= 50 && NewRanges(prefixes(list)).Len() < was/2 {
			return i18n.New("база сервисов повреждена")
		}
	}
	for _, c := range country.Codes() {
		var err error
		if geo[c] != nil {
			err = config.WriteAtomic(file(dir, c+".txt"), geo[c], 0o644)
		} else if err = os.Remove(file(dir, c+".txt")); errors.Is(err, os.ErrNotExist) {
			err = nil // страна больше не нужна: её прежний список не должен устаревать на диске
		}
		if err != nil {
			return err
		}
	}
	for _, n := range slices.Backward(names) { // dlc.dat последним: по нему видно время
		if err := config.WriteAtomic(file(dir, n), files[n], 0o644); err != nil {
			return err
		}
	}
	return nil
}

func (b *Base) Has(id string) bool { return b.lists[id] != nil }

// Rules — правила списка; пусто, если такого списка нет.
func (b *Base) Rules(id string) []Rule {
	var out []Rule
	_ = fields(b.lists[id], func(n uint64, v []byte) error {
		if n != 2 {
			return nil
		}
		r := Rule{}
		if err := fields(v, func(n uint64, v []byte) error {
			switch n {
			case 1:
				k, _ := binary.Uvarint(v)
				r.Kind = Kind(k)
			case 2:
				r.Value = strings.ToLower(string(v))
				if r.Kind == Regexp {
					r.Value = string(v)
				}
			}
			return nil
		}); err != nil {
			return err
		}
		if r.Value != "" {
			out = append(out, r)
		}
		return nil
	})
	if out != nil {
		out = append(out, extra[id]...)
	}
	return out
}

// Count — число правил без их разбора.
func (b *Base) Count(id string) int {
	c := 0
	_ = fields(b.lists[id], func(n uint64, _ []byte) error {
		if n == 2 {
			c++
		}
		return nil
	})
	if c > 0 {
		c += len(extra[id])
	}
	return c
}

// Nets — подсети сервиса, к которым приложение подключается без DNS.
func (b *Base) Nets(id string) []netip.Prefix { return b.nets[id] }

// CountryRules — домены, по имени которых страна уже понятна.
func (b *Base) CountryRules(code string) []Rule {
	var out []Rule
	c, _ := country.Get(code)
	for _, z := range c.Zones {
		out = append(out, Rule{Domain, z})
	}
	if id := national[code]; id != "" {
		out = append(out, b.Rules(id)...)
	}
	return out
}

// Geo — адреса страны.
func (b *Base) Geo(code string) *Ranges {
	b.geoMu.Lock()
	defer b.geoMu.Unlock()
	r := b.geo[code]
	if r == nil {
		p := prefixes(b.fresh[code])
		if len(p) == 0 {
			p = prefixes(builtinGeo()[code])
		}
		r = NewRanges(p)
		b.geo[code] = r
	}
	return r
}

// Downloaded: адреса всех этих стран скачаны, а не взяты из снимка.
func (b *Base) Downloaded(countries []string) bool {
	return !slices.ContainsFunc(countries, func(c string) bool { return b.fresh[c] == nil })
}

var errWire = errors.New("protobuf")

// fields обходит поля сообщения protobuf. Число передаётся в виде varint.
func fields(b []byte, f func(n uint64, v []byte) error) error {
	for len(b) > 0 {
		key, k := binary.Uvarint(b)
		if k <= 0 {
			return errWire
		}
		b = b[k:]
		var v []byte
		switch key & 7 {
		case 0:
			_, k := binary.Uvarint(b)
			if k <= 0 {
				return errWire
			}
			v, b = b[:k], b[k:]
		case 2:
			n, k := binary.Uvarint(b)
			if k <= 0 || n > uint64(len(b)-k) {
				return errWire
			}
			v, b = b[k:k+int(n)], b[k+int(n):]
		default:
			return errWire
		}
		if err := f(key>>3, v); err != nil {
			return err
		}
	}
	return nil
}

func index(b []byte) (map[string][]byte, error) {
	out := map[string][]byte{}
	err := fields(b, func(n uint64, v []byte) error {
		if n != 1 {
			return nil
		}
		return fields(v, func(n uint64, name []byte) error {
			if n == 1 {
				out[strings.ToLower(string(name))] = v
			}
			return nil
		})
	})
	return out, err
}

func prefixes(b []byte) []netip.Prefix {
	var out []netip.Prefix
	for l := range strings.Lines(string(b)) {
		if p, err := netip.ParsePrefix(strings.TrimSpace(l)); err == nil && p.Bits() >= 4 {
			out = append(out, p.Masked())
		}
	}
	return out
}

// Ranges — набор подсетей для быстрого поиска адреса.
type Ranges struct{ p []netip.Prefix }

func NewRanges(p []netip.Prefix) *Ranges {
	p = slices.Clone(p)
	slices.SortFunc(p, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
	// Вложенные подсети убираются: тогда ответ даёт одно сравнение.
	out := p[:0]
	for _, x := range p {
		if len(out) == 0 || !out[len(out)-1].Contains(x.Addr()) {
			out = append(out, x)
		}
	}
	return &Ranges{out}
}

func (r *Ranges) Len() int { return len(r.p) }

func (r *Ranges) Contains(a netip.Addr) bool {
	i, ok := slices.BinarySearchFunc(r.p, a, func(p netip.Prefix, a netip.Addr) int { return p.Addr().Compare(a) })
	return ok || i > 0 && r.p[i-1].Contains(a)
}
