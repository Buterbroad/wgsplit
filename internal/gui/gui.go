// Package gui — логика окна wgsplit. Методы App вызываются из JavaScript;
// само окно создаёт cmd/wgsplit-gui.
package gui

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"wgsplit/internal/base"
	"wgsplit/internal/config"
	"wgsplit/internal/control"
	"wgsplit/internal/daemon"
	"wgsplit/internal/engine"
	"wgsplit/internal/i18n"
	"wgsplit/internal/logx"
	"wgsplit/internal/match"
	"wgsplit/internal/paths"
	"wgsplit/internal/service"
	"wgsplit/internal/version"
	"wgsplit/internal/wgconf"
)

//go:embed ui
var ui embed.FS

// Assets — встроенные HTML, CSS и JS.
func Assets() fs.FS {
	f, err := fs.Sub(ui, "ui")
	if err != nil {
		panic(err)
	}
	return assets{f}
}

// assets добавляет к файлам окна переводы.
type assets struct{ fs.FS }

func (a assets) Open(name string) (fs.File, error) {
	if l, ok := strings.CutPrefix(name, "locales/"); ok {
		return i18n.Files().Open(l)
	}
	return a.FS.Open(name)
}

type App struct {
	p   paths.Paths
	cli string // wgsplit.exe рядом с окном: источник для установки службы

	// Функции окна, которых нет у пакета gui.
	PickFiles   func() ([]string, error)
	OpenChecker func() error
	OnTop       func(bool)
	CheckerOnly bool

	change sync.Mutex // изменения выполняются по одному
	hashes sync.Map   // путь -> fileHash
}

func New(p paths.Paths, cli string) *App { return &App{p: p, cli: cli} }

type Rule struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

type Preset struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Enabled bool   `json:"enabled"`
	Rules   []Rule `json:"rules"`
}

type Profile struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
	Protocol string `json:"protocol"`
	IPv6     bool   `json:"ipv6"`
	// Targets — что назначено туннелю этого профиля.
	Targets  []control.Target `json:"targets"`
	Warnings []string         `json:"warnings"`
	Error    string           `json:"error"`
}

type State struct {
	Running  bool      `json:"running"`
	Outdated bool      `json:"outdated"`
	Checker  bool      `json:"checker"`
	Active   string    `json:"active"`
	Profiles []Profile `json:"profiles"`
	Presets  []Preset  `json:"presets"`
	Custom   []Rule    `json:"custom"`
	// Mode действует, пока выключен AllTraffic.
	AllTraffic bool           `json:"allTraffic"`
	Mode       string         `json:"mode"`
	Services   []base.Service `json:"services"`
	BaseDate   time.Time      `json:"baseDate"` // пусто у встроенной базы
	RulesPath  string         `json:"rulesPath"`
	Problem    string         `json:"problem"`
	Status     *engine.Status `json:"status"`
	Language   string         `json:"language"`
	// LanguageSaved: язык выбран, а не определён по системе.
	LanguageSaved bool `json:"languageSaved"`
}

func (a *App) status() (*engine.Status, error) {
	b, err := daemon.Call(a.p, http.MethodGet, "/status", nil)
	if err != nil {
		return nil, err
	}
	s := new(engine.Status)
	return s, json.Unmarshal(b, s)
}

// State — всё, что показывает окно; опрашивается раз в секунду.
func (a *App) State() (*State, error) {
	saved := a.p.LoadLanguage()
	s := &State{Language: i18n.Current(), LanguageSaved: saved, Checker: a.CheckerOnly, RulesPath: a.p.Rules(), Outdated: a.outdated(), Profiles: []Profile{}, Presets: []Preset{}, Custom: []Rule{}, Services: []base.Service{}}
	st, err := a.status()
	if err == nil {
		s.Running, s.Status = true, st
	} else if !errors.Is(err, daemon.ErrNotRunning) {
		s.Problem = err.Error()
	}
	s.Active, _ = a.p.Active()
	names, err := a.p.ListProfiles()
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		s.Profiles = append(s.Profiles, a.profile(n))
	}
	r, err := config.Load(a.p.Rules())
	if err != nil {
		s.Problem = err.Error()
		return s, nil
	}
	rules := func(list []string) []Rule {
		out := make([]Rule, 0, len(list))
		for _, d := range list {
			out = append(out, Rule{d, !r.Disabled(d)})
		}
		return out
	}
	for id, p := range r.Presets {
		s.Presets = append(s.Presets, Preset{id, id, p.Enabled, rules(p.Domains)})
	}
	slices.SortFunc(s.Presets, func(x, y Preset) int { return strings.Compare(x.Title, y.Title) })
	s.Custom = rules(r.CustomDomains)
	s.AllTraffic, s.Mode = r.AllTraffic, r.SplitMode
	b, err := base.Open(a.p.State)
	if err != nil {
		s.Problem = err.Error()
		return s, nil
	}
	s.BaseDate = b.Date
	for i, p := range s.Profiles {
		for _, id := range r.Assigned(p.Name) {
			s.Profiles[i].Targets = append(s.Profiles[i].Targets, control.Describe(b, id))
		}
	}
	for _, id := range r.Services {
		s.Services = append(s.Services, b.Service(id))
	}
	return s, nil
}

func (a *App) profile(name string) Profile {
	p := Profile{Name: name, Warnings: []string{}, Targets: []control.Target{}}
	file, err := a.p.Profile(name)
	if err != nil {
		p.Error = err.Error()
		return p
	}
	c, err := wgconf.Load(file)
	if err != nil {
		p.Error = err.Error()
		return p
	}
	p.Protocol = c.Protocol()
	p.Endpoint = c.Peers[c.ExitPeer()].Endpoint
	p.IPv6 = slices.ContainsFunc(c.Addresses, func(x netip.Addr) bool { return x.Is6() })
	return p
}

type fileHash struct {
	size int64
	mod  time.Time
	sum  [32]byte
}

func (a *App) hash(path string) ([32]byte, bool) {
	st, err := os.Stat(path)
	if err != nil {
		return [32]byte{}, false
	}
	if v, ok := a.hashes.Load(path); ok {
		if h := v.(fileHash); h.size == st.Size() && h.mod.Equal(st.ModTime()) {
			return h.sum, true
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return [32]byte{}, false
	}
	h := fileHash{st.Size(), st.ModTime(), sha256.Sum256(b)}
	a.hashes.Store(path, h)
	return h.sum, true
}

// outdated: служба установлена из другой сборки, чем это окно. Старая версия
// может не понять новых ключей rules.yaml.
func (a *App) outdated() bool {
	bin, err := service.Binary()
	if err != nil || !service.Installed() {
		return false
	}
	mine, ok := a.hash(a.cli)
	if !ok {
		return false
	}
	theirs, ok := a.hash(bin)
	return !ok || mine != theirs
}

// Start включает туннель; при первом включении и после обновления программы
// ставит службу.
func (a *App) Start() error {
	a.change.Lock()
	defer a.change.Unlock()
	return a.start()
}

func (a *App) start() error {
	if _, err := a.p.Active(); err != nil {
		return i18n.New("сначала импортируйте конфиг WireGuard")
	}
	if !service.Installed() || a.outdated() {
		if _, err := os.Stat(a.cli); err != nil {
			return i18n.Errorf("рядом с окном нет %s: распакуйте архив целиком", filepath.Base(a.cli))
		}
		if _, err := service.Install(a.cli); err != nil {
			return i18n.Errorf("установка службы: %w", err)
		}
	}
	from := time.Now()
	if err := service.Start(); err != nil {
		if why := a.lastError(from); why != "" {
			return errors.New(why)
		}
		return err
	}
	return nil
}

func (a *App) Stop() error {
	a.change.Lock()
	defer a.change.Unlock()
	return a.stop()
}

func (a *App) stop() error {
	err := control.Stop(a.p)
	if errors.Is(err, daemon.ErrNotRunning) {
		return nil
	}
	return err
}

// Update заменяет установленную службу версией из папки окна.
func (a *App) Update() error {
	a.change.Lock()
	defer a.change.Unlock()
	_, err := a.status()
	running := err == nil
	if err := a.stop(); err != nil {
		return err
	}
	if running {
		return a.start()
	}
	_, err = service.Install(a.cli)
	return err
}

var logErr = regexp.MustCompile(`^time=(\S+) level=ERROR .*? err="?(.*?)"?$`)

// lastError достаёт из журнала причину неудачного запуска.
func (a *App) lastError(since time.Time) string {
	text, err := a.Logs(20)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(text), "\n")
	for _, l := range slices.Backward(lines) {
		m := logErr.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil {
			continue
		}
		if t, err := time.Parse(time.RFC3339, m[1]); err != nil || t.Before(since.Add(-time.Second)) {
			return ""
		}
		return strings.ReplaceAll(m[2], `\"`, `"`)
	}
	return ""
}

func (a *App) Use(name string) error {
	a.change.Lock()
	defer a.change.Unlock()
	return control.Use(a.p, name)
}

func (a *App) DeleteProfile(name string) error {
	a.change.Lock()
	defer a.change.Unlock()
	return control.Delete(a.p, name)
}

var badName = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

// profileName делает из имени файла свободное имя профиля.
func (a *App) profileName(file string) string {
	base := strings.TrimSuffix(filepath.Base(file), filepath.Ext(file))
	base = strings.Trim(badName.ReplaceAllString(base, "-"), "-_")
	if base == "" {
		base = "wg"
	}
	base = base[:min(len(base), 28)]
	have, _ := a.p.ListProfiles()
	taken := func(n string) bool {
		return slices.ContainsFunc(have, func(h string) bool { return strings.EqualFold(h, n) })
	}
	name := base
	for i := 2; taken(name); i++ {
		name = fmt.Sprintf("%s-%d", base, i)
	}
	return name
}

type Imported struct {
	Added    []string `json:"added"`
	Warnings []string `json:"warnings"`
}

// File — выбранный пользователем конфиг.
type File struct {
	Name string `json:"name"`
	Data []byte `json:"data"`
}

// ReadFiles читает выбранные файлы. Конфиг WireGuard занимает единицы килобайт.
func ReadFiles(paths []string) ([]File, error) {
	out := []File{}
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if st.Size() > 1<<20 {
			return nil, i18n.Errorf("%s: слишком большой файл для конфига WireGuard", filepath.Base(p))
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		out = append(out, File{filepath.Base(p), b})
	}
	return out, nil
}

// Import открывает выбор файлов и добавляет каждый конфиг отдельным профилем.
func (a *App) Import() (*Imported, error) {
	picked, err := a.PickFiles()
	if err != nil {
		return nil, err
	}
	files, err := ReadFiles(picked)
	if err != nil {
		return nil, err
	}
	return a.ImportFiles(files)
}

// ImportFiles сохраняет уже прочитанные конфиги.
func (a *App) ImportFiles(files []File) (*Imported, error) {
	a.change.Lock()
	defer a.change.Unlock()
	out := &Imported{Added: []string{}, Warnings: []string{}}
	var errs []error
	for _, f := range files {
		name := a.profileName(f.Name)
		c, _, err := control.Import(a.p, f.Data, name, false)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f.Name, err))
			continue
		}
		out.Added = append(out.Added, name)
		for _, w := range c.Warnings {
			out.Warnings = append(out.Warnings, name+": "+w)
		}
	}
	return out, errors.Join(errs...)
}

func (a *App) edit(f func(path string) error) error {
	return a.fresh(func() error { return control.EditRules(a.p, f) })
}

// fresh не даёт менять правила, пока работает служба другой версии.
func (a *App) fresh(f func() error) error {
	a.change.Lock()
	defer a.change.Unlock()
	if a.outdated() {
		if _, err := a.status(); err == nil {
			return i18n.New("работает служба другой версии: сначала нажмите «Обновить службу»")
		}
	}
	return f()
}

// Targets — подсказки для назначения: страны и сервисы.
func (a *App) Targets(q string) ([]control.Target, error) {
	b, err := base.Open(a.p.State)
	if err != nil {
		return nil, err
	}
	return control.Targets(b, q), nil
}

// Assign отдаёт туннелю профиля страну, сервис, домен или подсеть.
func (a *App) Assign(profile, target string) error {
	return a.fresh(func() error { _, err := control.Assign(a.p, profile, []string{target}); return err })
}

func (a *App) Unassign(target string) error {
	return a.fresh(func() error { _, err := control.Assign(a.p, "", []string{target}); return err })
}

func (a *App) SetPreset(id string, on bool) error {
	return a.edit(func(path string) error { return config.SetPreset(path, id, on) })
}

func (a *App) SetRule(rule string, on bool) error {
	return a.edit(func(path string) error {
		_, err := config.SetDomains(path, []string{rule}, on, nil)
		return err
	})
}

// AddDomain добавляет домен или URL; subdomains добавляет и «*.домен».
func (a *App) AddDomain(domain string, subdomains bool) error {
	n, err := match.Normalize(domain)
	if err != nil {
		return err
	}
	list := []string{n}
	if subdomains && !strings.HasPrefix(n, "*.") {
		list = append(list, "*."+n)
	}
	return a.edit(func(path string) error {
		added, err := config.EditDomains(path, list, true)
		if err == nil && len(added) == 0 {
			return i18n.New("этот домен уже в списке")
		}
		return err
	})
}

func (a *App) RemoveDomain(rule string) error {
	return a.edit(func(path string) error {
		if _, err := config.EditDomains(path, []string{rule}, false); err != nil {
			return err
		}
		// Правило пресета с тем же именем должно остаться выключенным.
		r, err := config.Load(path)
		if err != nil {
			return err
		}
		for _, p := range r.Presets {
			if slices.Contains(p.Domains, rule) {
				return nil
			}
		}
		_, err = config.SetDomains(path, []string{rule}, true, nil)
		return err
	})
}

func (a *App) SetAllTraffic(on bool) error {
	return a.edit(func(path string) error { return config.SetAllTraffic(path, on) })
}

func (a *App) SetMode(mode string) error {
	return a.edit(func(path string) error { return config.SetMode(path, mode) })
}

// Catalog ищет сервисы в базе; пустой запрос даёт популярные.
func (a *App) Catalog(query string) ([]base.Service, error) {
	b, err := base.Open(a.p.State)
	if err != nil {
		return nil, err
	}
	return b.Search(query, 30), nil
}

func (a *App) AddService(id string) error {
	return a.edit(func(path string) error { return control.AddServices(a.p, path, []string{id}) })
}

func (a *App) RemoveService(id string) error {
	return a.edit(func(path string) error {
		_, err := config.EditServices(path, []string{id}, false)
		return err
	})
}

// Logs возвращает последние n строк журнала.
func (a *App) Logs(n int) (string, error) {
	var b bytes.Buffer
	err := logx.Tail(context.Background(), a.p.Log, n, false, &b)
	return b.String(), err
}

// Languages — язык окна до первого опроса и список доступных.
type Languages struct {
	Current string          `json:"current"`
	List    []i18n.Language `json:"list"`
}

func (a *App) Language() Languages { return Languages{i18n.Current(), i18n.Languages()} }

// About — версия и сведения о сборке.
func (a *App) About() (version.Info, error) { return version.Get(), nil }

func (a *App) SetLanguage(code string) error { return a.p.SetLanguage(code) }

func (a *App) OpenCheckWindow() error { return a.OpenChecker() }

func (a *App) SetOnTop(on bool) { a.OnTop(on) }
