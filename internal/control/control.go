// Package control — действия над wgsplit, общие для CLI и окна.
package control

import (
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"wgsplit/internal/base"
	"wgsplit/internal/config"
	"wgsplit/internal/country"
	"wgsplit/internal/daemon"
	"wgsplit/internal/i18n"
	"wgsplit/internal/paths"
	"wgsplit/internal/service"
	"wgsplit/internal/tunnel"
	"wgsplit/internal/wgconf"
)

// Import проверяет текст .conf и сохраняет его профилем name. Первый профиль
// становится активным: тогда selected == true.
func Import(p paths.Paths, b []byte, name string, force bool) (c *wgconf.Config, selected bool, err error) {
	text, err := wgconf.Text(b)
	if err != nil {
		return nil, false, err
	}
	if c, err = wgconf.Parse(text); err != nil {
		return nil, false, err
	}
	if err := tunnel.Validate(c); err != nil {
		return nil, false, err
	}
	dst, err := p.Profile(name)
	if err != nil {
		return nil, false, err
	}
	if _, err := os.Stat(dst); err == nil && !force {
		return nil, false, i18n.Errorf("профиль %s уже есть", name)
	}
	if err := config.WriteAtomic(dst, []byte(text), 0o600); err != nil {
		return nil, false, err
	}
	if _, err := p.Active(); err != nil {
		return c, true, p.SetActive(name)
	}
	return c, false, nil
}

// Delete удаляет профиль. Активный профиль работающего туннеля удалить нельзя.
func Delete(p paths.Paths, name string) error {
	file, err := p.Profile(name)
	if err != nil {
		return err
	}
	active, _ := p.Active()
	if active == name {
		if _, err := daemon.Call(p, http.MethodGet, "/status", nil); err == nil {
			return i18n.New("этот профиль сейчас работает: выключите туннель или выберите другой")
		}
	}
	if _, err := os.Stat(file); err != nil {
		return err
	}
	// Назначения снимаются раньше, чем исчезнет файл: так закроется и туннель.
	r, err := config.Load(p.Rules())
	if err != nil {
		return err
	}
	if have := r.Assigned(name); len(have) > 0 {
		if err := EditRules(p, func(path string) error { return config.Assign(path, "", have) }); err != nil {
			return err
		}
	}
	if err := os.Remove(file); err != nil || active != name {
		return err
	}
	list, err := p.ListProfiles()
	if err != nil {
		return err
	}
	if len(list) == 0 {
		return p.ClearActive()
	}
	return p.SetActive(list[0])
}

// Use выбирает профиль, а у работающего туннеля переключает его на ходу.
func Use(p paths.Paths, name string) error {
	file, err := p.Profile(name)
	if err != nil {
		return err
	}
	if _, err := wgconf.Load(file); err != nil {
		return i18n.Errorf("профиль %s: %w", name, err)
	}
	_, err = daemon.Call(p, http.MethodPost, "/use", map[string]string{"profile": name})
	if errors.Is(err, daemon.ErrNotRunning) {
		return p.SetActive(name)
	}
	return err
}

// Reload применяет rules.yaml к работающему туннелю; если он выключен,
// правила подхватятся при запуске.
func Reload(p paths.Paths) error {
	_, err := daemon.Call(p, http.MethodPost, "/reload", nil)
	if errors.Is(err, daemon.ErrNotRunning) {
		return nil
	}
	return err
}

// EditRules меняет rules.yaml и применяет его. Если работающий процесс не
// принял правку, файл возвращается к прежнему виду.
func EditRules(p paths.Paths, edit func(path string) error) error {
	old, err := os.ReadFile(p.Rules())
	if err != nil {
		return err
	}
	if err := edit(p.Rules()); err != nil {
		return err
	}
	now, err := os.ReadFile(p.Rules())
	if err != nil || slices.Equal(old, now) {
		return err
	}
	if err := Reload(p); err != nil {
		return errors.Join(err, config.WriteAtomic(p.Rules(), old, 0o644), Reload(p))
	}
	return nil
}

// AddServices добавляет в rules.yaml сервисы, которые есть в базе.
func AddServices(p paths.Paths, path string, ids []string) error {
	b, err := base.Open(p.State)
	if err != nil {
		return err
	}
	ids = slices.Clone(ids)
	for i, name := range ids {
		id, ok := b.Find(name)
		if !ok {
			return i18n.Errorf("сервиса %q нет в базе, поиск: wgsplit services СЛОВО", name)
		}
		ids[i] = id
	}
	_, err = config.EditServices(path, ids, true)
	return err
}

// RemoveServices убирает сервисы; имя может быть и привычным: claude, gemini.
func RemoveServices(p paths.Paths, path string, ids []string) error {
	b, err := base.Open(p.State)
	if err != nil {
		return err
	}
	for _, name := range ids {
		list := []string{name}
		id, ok := b.Find(name)
		if ok && id != name {
			list = append(list, id)
		}
		changed, err := config.EditServices(path, list, false)
		if err != nil {
			return err
		}
		if len(changed) == 0 && !ok {
			return i18n.Errorf("сервиса %q нет в базе, поиск: wgsplit services СЛОВО", name)
		}
	}
	return nil
}

// Toggle включает и выключает сервис, свой пресет или отдельное правило.
func Toggle(p paths.Paths, path, name string, on bool) error {
	r, err := config.Load(path)
	if err != nil {
		return err
	}
	if _, ok := r.Presets[name]; ok {
		return config.SetPreset(path, name, on)
	}
	if !strings.Contains(name, ".") {
		if on {
			return AddServices(p, path, []string{name})
		}
		return RemoveServices(p, path, []string{name})
	}
	b, err := base.Open(p.State)
	if err != nil {
		return err
	}
	_, err = config.SetDomains(path, []string{name}, on, func(rule string) bool {
		ids := slices.Clone(r.Services)
		list, _ := r.Assignments() // файл уже проверен
		for _, a := range list {
			if a.Kind == config.TargetService {
				ids = append(ids, a.Target)
			}
		}
		return slices.ContainsFunc(ids, func(id string) bool {
			return slices.ContainsFunc(b.Rules(id), func(x base.Rule) bool {
				return (x.Kind == base.Domain || x.Kind == base.Full) && (x.Value == rule || x.String() == rule)
			})
		})
	})
	return err
}

// Target — назначение туннеля с названием для показа.
type Target struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Title string `json:"title"`
	Site  string `json:"site"` // сайт для проверки
}

func Describe(b *base.Base, id string) Target {
	t := Target{ID: id, Title: id}
	a, err := config.ParseTarget(id)
	if err == nil {
		t.Kind = a.Kind
	}
	switch t.Kind {
	case config.TargetCountry:
		c, _ := country.Get(a.Target)
		t.Title, t.Site = c.Name(), c.Site
	case config.TargetService:
		s := b.Service(id)
		t.Title, t.Site = s.Title, s.Site
	}
	return t
}

// ResolveTarget понимает код и название страны, сервис по любому имени, домен,
// ссылку и подсеть.
func ResolveTarget(b *base.Base, s string) (string, error) {
	s = strings.TrimSpace(s)
	if c, ok := country.Find(s); ok {
		return c.Code, nil
	}
	a, err := config.ParseTarget(s)
	if err == nil && a.Kind != config.TargetService {
		return a.Target, nil
	}
	if id, ok := b.Find(s); ok {
		return id, nil
	}
	if err != nil && strings.Contains(s, ".") {
		return "", err
	}
	return "", i18n.Errorf("%q: нет такой страны или сервиса; впишите название иначе либо укажите домен", s)
}

// Targets подсказывает страны и сервисы по части названия. Пустой запрос даёт
// все страны.
func Targets(b *base.Base, q string) []Target {
	out := []Target{}
	for _, c := range country.Search(q) {
		out = append(out, Target{ID: c.Code, Kind: config.TargetCountry, Title: c.Name(), Site: c.Site})
	}
	if strings.TrimSpace(q) == "" {
		return out
	}
	for _, s := range b.Search(q, 20) {
		// Код страны важнее одноимённого списка базы.
		if _, ok := country.Get(s.ID); !ok {
			out = append(out, Target{ID: s.ID, Kind: config.TargetService, Title: s.Title, Site: s.Site})
		}
	}
	return out
}

// Assign отдаёт назначения туннелю профиля, забирая их у прежнего. Пустой
// profile только снимает назначения.
func Assign(p paths.Paths, profile string, targets []string) ([]string, error) {
	if profile != "" {
		file, err := p.Profile(profile)
		if err != nil {
			return nil, err
		}
		if _, err := wgconf.Load(file); err != nil {
			return nil, i18n.Errorf("профиль %s: %w", profile, err)
		}
	}
	b, err := base.Open(p.State)
	if err != nil {
		return nil, err
	}
	r, err := config.Load(p.Rules())
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(targets))
	for i, t := range targets {
		// Снять можно и сервис, который исчез из базы.
		if low := strings.ToLower(t); profile == "" && slices.ContainsFunc(r.Assign, func(s string) bool { return strings.HasSuffix(s, "="+low) }) {
			ids[i] = low
		} else if ids[i], err = ResolveTarget(b, t); err != nil {
			return nil, err
		}
	}
	return ids, EditRules(p, func(path string) error { return config.Assign(path, profile, ids) })
}

// Stop ждёт полной остановки, то есть возврата системного DNS.
func Stop(p paths.Paths) error {
	if _, err := daemon.Call(p, http.MethodPost, "/stop", nil); err != nil {
		if errors.Is(err, daemon.ErrNotRunning) && service.Installed() {
			if serr := service.Stop(); serr != nil {
				return serr
			}
		}
		return err
	}
	for range 100 {
		if _, err := daemon.Call(p, http.MethodGet, "/status", nil); errors.Is(err, daemon.ErrNotRunning) {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return i18n.New("процесс не завершился за 20 секунд, причина в журнале")
}
