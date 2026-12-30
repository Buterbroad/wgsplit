// Package config читает и правит rules.yaml.
package config

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"wgsplit/internal/i18n"
	"wgsplit/internal/match"
)

//go:embed rules.default.yaml
var defaultRules []byte

type DNS struct {
	Listen          string              `yaml:"listen"`
	DirectUpstreams []string            `yaml:"direct_upstreams"`
	TunnelUpstreams []string            `yaml:"tunnel_upstreams"`
	ForwardZones    map[string][]string `yaml:"forward_zones"`
	// ExtraUpstreams — DNS дополнительных туннелей, каждому достаётся свой.
	ExtraUpstreams []string `yaml:"extra_upstreams"`
}

type Routes struct {
	MinLifetime       time.Duration `yaml:"min_lifetime"`
	IdleTimeout       time.Duration `yaml:"idle_timeout"`
	MaxEntries        int           `yaml:"max_entries"`
	IncludeAllowedIPs bool          `yaml:"include_allowed_ips"`
}

type Preset struct {
	Enabled    bool     `yaml:"enabled"`
	Domains    []string `yaml:"domains"`
	PrefixURLs []string `yaml:"prefix_urls"`
}

// Режимы: что идёт в туннель, пока не включён all_traffic.
const (
	ModeSelected = "selected" // выбранные сервисы и свои домены
	ModeRussian  = "russian"  // только российские ресурсы
	ModeWestern  = "western"  // всё, кроме российских и белорусских ресурсов
	ModeAll      = "all"      // весь трафик; в файле задаётся ключом all_traffic
)

type Rules struct {
	AllTraffic bool     `yaml:"all_traffic"`
	SplitMode  string   `yaml:"mode"`
	Services   []string `yaml:"services"`
	// Assign — что идёт через туннели других профилей: «профиль=назначение».
	Assign        []string          `yaml:"assign"`
	Interface     string            `yaml:"interface"`
	DNS           DNS               `yaml:"dns"`
	Routes        Routes            `yaml:"routes"`
	Presets       map[string]Preset `yaml:"presets"` // свои наборы доменов; встроенных больше нет, см. Migrate
	CustomDomains []string          `yaml:"custom_domains"`
	CustomCIDRs   []string          `yaml:"custom_cidrs"`
	// DisabledDomains — выключенные правила из сервисов, пресетов и custom_domains.
	DisabledDomains []string `yaml:"disabled_domains"`
}

// EnsureFile создаёт файл с правилами по умолчанию, если его ещё нет.
func EnsureFile(path string) error {
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return WriteAtomic(path, localize(defaultRules), 0o644)
}

var commentRe = regexp.MustCompile(`(?m)^( *)# .*(\n *# .*)*`)

// localize переводит комментарии rules.yaml; ключ — весь блок комментария.
func localize(b []byte) []byte {
	return commentRe.ReplaceAllFunc(b, func(block []byte) []byte {
		lines := strings.Split(string(block), "\n")
		indent := lines[0][:strings.Index(lines[0], "#")]
		for i, l := range lines {
			lines[i] = strings.TrimPrefix(strings.TrimLeft(l, " "), "# ")
		}
		text := i18n.T(strings.Join(lines, "\n"))
		return []byte(indent + "# " + strings.ReplaceAll(text, "\n", "\n"+indent+"# "))
	})
}

func Load(path string) (*Rules, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return r, nil
}

var (
	ifaceRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,15}$`)
	serviceRe = regexp.MustCompile(`^[a-z0-9][a-z0-9!@._-]*$`)
)

// Mode — действующий режим с учётом all_traffic.
func (r *Rules) Mode() string {
	if r.AllTraffic {
		return ModeAll
	}
	return r.SplitMode
}

// defaultExtra действует и для rules.yaml прежних версий, где ключа ещё нет.
var defaultExtra = []string{
	"https://dns.google/dns-query#8.8.4.4",
	"tls://dns.quad9.net#149.112.112.112",
	"https://unfiltered.adguard-dns.com/dns-query#94.140.14.140",
	"https://unfiltered.adguard-dns.com/dns-query#94.140.14.141",
	"https://doh.opendns.com/dns-query#208.67.222.222",
	"https://doh.opendns.com/dns-query#208.67.220.220",
}

func Parse(b []byte) (*Rules, error) {
	r := &Rules{
		SplitMode: ModeSelected,
		Interface: "wgsplit0",
		DNS:       DNS{Listen: "127.0.0.1:53", ExtraUpstreams: defaultExtra},
		Routes:    Routes{MinLifetime: 30 * time.Minute, IdleTimeout: 30 * time.Minute, MaxEntries: 8192},
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(r); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if !slices.Contains([]string{ModeSelected, ModeRussian, ModeWestern}, r.SplitMode) {
		return nil, i18n.Errorf("mode: ожидалось selected, russian или western, получено %q", r.SplitMode)
	}
	for _, id := range r.Services {
		if !serviceRe.MatchString(id) {
			return nil, i18n.Errorf("services: недопустимое имя %q", id)
		}
	}
	if _, err := r.Assignments(); err != nil {
		return nil, err
	}
	if !ifaceRe.MatchString(r.Interface) {
		return nil, i18n.Errorf("interface: недопустимое имя %q", r.Interface)
	}
	ap, err := netip.ParseAddrPort(r.DNS.Listen)
	if err != nil {
		return nil, fmt.Errorf("dns.listen: %w", err)
	}
	if !ap.Addr().IsLoopback() || ap.Port() == 0 {
		return nil, i18n.New("dns.listen: нужен адрес loopback с портом, например 127.0.0.1:53")
	}
	if len(r.DNS.DirectUpstreams) == 0 || len(r.DNS.TunnelUpstreams) == 0 {
		return nil, i18n.New("dns: нужны direct_upstreams и tunnel_upstreams")
	}
	if r.Routes.MinLifetime < time.Minute || r.Routes.IdleTimeout < 0 || r.Routes.MaxEntries < 1 {
		return nil, i18n.New("routes: min_lifetime не меньше 1m, idle_timeout не меньше 0, max_entries больше 0")
	}
	if _, err := match.New(r.allDomains()); err != nil {
		return nil, err
	}
	if _, err := match.New(r.DisabledDomains); err != nil {
		return nil, err
	}
	if _, err := r.CIDRs(); err != nil {
		return nil, err
	}
	for _, u := range r.PrefixURLs() {
		if p, err := url.Parse(u); err != nil || p.Scheme != "https" || p.Hostname() == "" {
			return nil, i18n.Errorf("prefix_urls: нужен https-адрес, получено %q", u)
		}
	}
	return r, nil
}

func (r *Rules) enabled(f func(Preset)) {
	names := make([]string, 0, len(r.Presets))
	for n, p := range r.Presets {
		if p.Enabled {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	for _, n := range names {
		f(r.Presets[n])
	}
}

func (r *Rules) allDomains() []string {
	var out []string
	r.enabled(func(p Preset) { out = append(out, p.Domains...) })
	return append(out, r.CustomDomains...)
}

// Disabled сообщает, что правило выключено в disabled_domains.
func (r *Rules) Disabled(rule string) bool {
	n, err := match.Normalize(rule)
	return err == nil && slices.ContainsFunc(r.DisabledDomains, func(d string) bool {
		have, err := match.Normalize(d)
		return err == nil && have == n
	})
}

// has сообщает, есть ли правило в пресетах, в том числе выключенных, или в custom_domains.
func (r *Rules) has(rule string) bool {
	lists := [][]string{r.CustomDomains}
	for _, p := range r.Presets {
		lists = append(lists, p.Domains)
	}
	return slices.ContainsFunc(slices.Concat(lists...), func(d string) bool {
		n, err := match.Normalize(d)
		return err == nil && n == rule
	})
}

// Domains — все активные правила без повторов.
func (r *Rules) Domains() []string { return r.active(r.allDomains()) }

// Custom — активные свои домены: они идут в туннель в любом режиме.
func (r *Rules) Custom() []string { return r.active(slices.Clone(r.CustomDomains)) }

func (r *Rules) active(list []string) []string {
	out := slices.DeleteFunc(list, r.Disabled)
	slices.Sort(out)
	return slices.Compact(out)
}

func (r *Rules) PrefixURLs() []string {
	var out []string
	r.enabled(func(p Preset) { out = append(out, p.PrefixURLs...) })
	slices.Sort(out)
	return slices.Compact(out)
}

func (r *Rules) CIDRs() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range r.CustomCIDRs {
		p, err := parsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("custom_cidrs: %w", err)
		}
		if p.Bits() <= 1 {
			return nil, i18n.Errorf("custom_cidrs: %s перехватит весь трафик", s)
		}
		out = append(out, p)
	}
	return out, nil
}

// EditDomains добавляет или удаляет строки custom_domains, не трогая
// остальной текст файла и комментарии.
func EditDomains(path string, domains []string, add bool) (changed []string, err error) {
	return editList(path, "custom_domains", domains, add, match.Normalize)
}

// EditServices добавляет или удаляет сервисы из базы.
func EditServices(path string, ids []string, add bool) (changed []string, err error) {
	return editList(path, "services", ids, add, func(s string) (string, error) {
		return strings.ToLower(strings.TrimSpace(s)), nil
	})
}

// SetAllTraffic включает или выключает «весь трафик», не меняя режим под ним.
func SetAllTraffic(path string, on bool) error {
	return setScalar(path, "all_traffic", strconv.FormatBool(on))
}

// SetMode выбирает режим; ModeAll — то же, что SetAllTraffic(true).
func SetMode(path, mode string) error {
	if mode == ModeAll {
		return SetAllTraffic(path, true)
	}
	if err := setScalar(path, "mode", mode); err != nil {
		return err
	}
	return SetAllTraffic(path, false)
}

// setScalar меняет значение ключа верхнего уровня; если ключа нет, как в
// файлах прежних версий, он дописывается в конец.
func setScalar(path, key, value string) error {
	src, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return err
	}
	lines := strings.Split(strings.TrimRight(string(src), "\n"), "\n")
	found := false
	if len(doc.Content) > 0 {
		c := doc.Content[0].Content
		for i := 0; i+1 < len(c); i += 2 {
			if v := c[i+1]; c[i].Value == key {
				if v.Value == value {
					return nil
				}
				if v.Kind != yaml.ScalarNode || v.Style != 0 || v.Line != c[i].Line || v.Value == "" {
					return i18n.Errorf("не удалось изменить %s, поправьте rules.yaml вручную", key)
				}
				l := lines[v.Line-1]
				lines[v.Line-1] = l[:v.Column-1] + value + l[v.Column-1+len(v.Value):]
				found = true
			}
		}
	}
	if !found {
		lines = append(lines, key+": "+value)
	}
	out := []byte(strings.Join(lines, "\n") + "\n")
	if _, err := Parse(out); err != nil {
		return i18n.Errorf("правка отменена: %w", err)
	}
	return WriteAtomic(path, out, 0o644)
}

// SetDomains включает или выключает отдельные правила, не удаляя их. known
// узнаёт правила сервисов: их списки лежат в базе, а не в файле.
func SetDomains(path string, domains []string, on bool, known func(string) bool) ([]string, error) {
	if !on {
		r, err := Load(path)
		if err != nil {
			return nil, err
		}
		for _, d := range domains {
			n, err := match.Normalize(d)
			if err != nil {
				return nil, err
			}
			if !r.has(n) && (known == nil || !known(n)) {
				return nil, i18n.Errorf("правила %s нет ни в сервисах, ни в своих доменах", n)
			}
		}
	}
	return editList(path, "disabled_domains", domains, !on, match.Normalize)
}

// SetPreset включает или выключает пресет, меняя в файле одну строку.
func SetPreset(path, name string, on bool) error {
	src, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return err
	}
	child := func(n *yaml.Node, key string) (k, v *yaml.Node) {
		for i := 0; n != nil && n.Kind == yaml.MappingNode && i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == key {
				return n.Content[i], n.Content[i+1]
			}
		}
		return nil, nil
	}
	if len(doc.Content) == 0 {
		return i18n.New("rules.yaml пуст")
	}
	_, presets := child(doc.Content[0], "presets")
	_, preset := child(presets, name)
	if preset == nil {
		return i18n.Errorf("пресета %q нет в rules.yaml", name)
	}
	if preset.Style&yaml.FlowStyle != 0 || len(preset.Content) == 0 {
		return i18n.Errorf("пресет %q записан в одну строку; перепишите его блоком", name)
	}
	lines := strings.Split(string(src), "\n")
	if _, v := child(preset, "enabled"); v != nil {
		l := lines[v.Line-1]
		lines[v.Line-1] = l[:v.Column-1] + strconv.FormatBool(on) + l[v.Column-1+len(v.Value):]
	} else {
		first := preset.Content[0]
		lines = slices.Insert(lines, first.Line-1, fmt.Sprintf("%senabled: %t", strings.Repeat(" ", first.Column-1), on))
	}
	out := []byte(strings.Join(lines, "\n"))
	r, err := Parse(out)
	if err != nil {
		return i18n.Errorf("правка отменена: %w", err)
	}
	if r.Presets[name].Enabled != on {
		return i18n.Errorf("не удалось изменить пресет %q, поправьте rules.yaml вручную", name)
	}
	return WriteAtomic(path, out, 0o644)
}

func editList(path, list string, domains []string, add bool, norm func(string) (string, error)) (changed []string, err error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	for _, d := range domains {
		n, err := norm(d)
		if err != nil {
			return nil, err
		}
		next, ok, err := editOne(src, list, n, add, norm)
		if err != nil {
			return nil, err
		}
		if ok {
			src, changed = next, append(changed, n)
		}
	}
	if len(changed) == 0 {
		return nil, nil
	}
	if _, err := Parse(src); err != nil {
		return nil, i18n.Errorf("правка отменена: %w", err)
	}
	return changed, WriteAtomic(path, src, 0o644)
}

func editOne(src []byte, list, domain string, add bool, norm func(string) (string, error)) ([]byte, bool, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, false, err
	}
	lines := strings.Split(strings.TrimRight(string(src), "\n"), "\n")
	join := func(l []string) []byte { return []byte(strings.Join(l, "\n") + "\n") }
	item := fmt.Sprintf("- %q", domain)

	var key, val *yaml.Node
	if len(doc.Content) > 0 {
		c := doc.Content[0].Content
		for i := 0; i+1 < len(c); i += 2 {
			if c[i].Value == list {
				key, val = c[i], c[i+1]
			}
		}
	}
	if key == nil {
		if !add {
			return src, false, nil
		}
		return join(append(lines, list+":", "  "+item)), true, nil
	}
	if len(val.Content) == 0 {
		if !add {
			return src, false, nil
		}
		lines[key.Line-1] = list + ":"
		return join(slices.Insert(lines, key.Line, "  "+item)), true, nil
	}
	if val.Style&yaml.FlowStyle != 0 {
		return nil, false, i18n.Errorf("%s записан в одну строку [a, b]; перепишите его списком с дефисами", list)
	}
	for _, n := range val.Content {
		if have, err := norm(n.Value); err == nil && have == domain {
			if add {
				return src, false, nil
			}
			return join(slices.Delete(lines, n.Line-1, n.Line)), true, nil
		}
	}
	if !add {
		return src, false, nil
	}
	last := val.Content[len(val.Content)-1]
	return join(slices.Insert(lines, last.Line, strings.Repeat(" ", val.Column-1)+item)), true, nil
}

// WriteAtomic пишет файл через временный и переименование.
func WriteAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
