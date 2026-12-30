package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"text/tabwriter"

	"wgsplit/internal/base"
	"wgsplit/internal/config"
	"wgsplit/internal/control"
	"wgsplit/internal/country"
	"wgsplit/internal/daemon"
	"wgsplit/internal/engine"
	"wgsplit/internal/i18n"
	"wgsplit/internal/tunnel"
)

func openBase() (*base.Base, error) { return base.Open(p.State) }

func modeName(m string) string {
	switch m {
	case config.ModeAll:
		return i18n.T("Весь трафик через туннель")
	case config.ModeRussian:
		return i18n.T("Только российские ресурсы")
	case config.ModeWestern:
		return i18n.T("Только западные ресурсы")
	}
	return i18n.T("Только выбранные сервисы")
}

// modeDone показывает действующий режим после изменения.
func modeDone() error {
	r, err := config.Load(p.Rules())
	if err != nil {
		return err
	}
	m := r.Mode()
	i18n.Printf("Режим: %s\n", modeName(m))
	if runtime.GOOS == "linux" && (m == config.ModeAll || m == config.ModeWestern) {
		fmt.Println(i18n.T("внимание:"), i18n.T("в этом режиме сервер может перестать отвечать на подключения из интернета, в том числе по SSH"))
	}
	return nil
}

func cmdAllTraffic(args []string) error {
	pos, err := parse(flags("all-traffic"), args, 1, 1)
	if err != nil {
		return err
	}
	if pos[0] != "on" && pos[0] != "off" {
		return i18n.New("укажите on или off")
	}
	if err := control.EditRules(p, func(path string) error { return config.SetAllTraffic(path, pos[0] == "on") }); err != nil {
		return err
	}
	return modeDone()
}

func cmdMode(args []string) error {
	pos, err := parse(flags("mode"), args, 0, 1)
	if err != nil {
		return err
	}
	if len(pos) == 1 {
		if err := control.EditRules(p, func(path string) error { return config.SetMode(path, pos[0]) }); err != nil {
			return err
		}
	}
	return modeDone()
}

// cmdServices без слова показывает добавленные и популярные сервисы.
func cmdServices(args []string) error {
	pos, err := parse(flags("services"), args, 0, 1)
	if err != nil {
		return err
	}
	r, err := config.Load(p.Rules())
	if err != nil {
		return err
	}
	b, err := openBase()
	if err != nil {
		return err
	}
	q := strings.Join(pos, "")
	found := b.Search(q, 50)
	if q == "" {
		for _, id := range slices.Backward(r.Services) {
			found = slices.DeleteFunc(found, func(s base.Service) bool { return s.ID == id })
			found = slices.Insert(found, 0, b.Service(id))
		}
	}
	if len(found) == 0 {
		return i18n.New("ничего не найдено")
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	for _, s := range found {
		mark := " "
		if slices.Contains(r.Services, s.ID) {
			mark = "*"
		}
		fmt.Fprintf(w, "%s %s\t%s\t%s\n", mark, s.ID, s.Title, i18n.Sprintf("правил: %d", s.Rules))
	}
	return w.Flush()
}

func editServices(args []string, add bool) error {
	pos, err := parse(flags("service"), args, 1, -1)
	if err != nil {
		return err
	}
	for i := range pos {
		pos[i] = strings.ToLower(pos[i])
	}
	if err := control.EditRules(p, func(path string) error {
		if add {
			return control.AddServices(p, path, pos)
		}
		return control.RemoveServices(p, path, pos)
	}); err != nil {
		return err
	}
	verb := i18n.T("добавлено:")
	if !add {
		verb = i18n.T("удалено:")
	}
	fmt.Println(verb, strings.Join(pos, ", "))
	r, err := config.Load(p.Rules())
	if err == nil && r.Mode() != config.ModeSelected {
		i18n.Printf("Список сервисов действует в режиме «%s»\n", modeName(config.ModeSelected))
	}
	return err
}

func cmdAssign(args []string) error {
	pos, err := parse(flags("assign"), args, 2, -1)
	if err != nil {
		return err
	}
	ids, err := control.Assign(p, pos[0], pos[1:])
	if err == nil {
		i18n.Printf("Через туннель %s: %s\n", pos[0], strings.Join(ids, ", "))
	}
	return err
}

// cmdCountries показывает коды стран: все или найденные по слову.
func cmdCountries(args []string) error {
	pos, err := parse(flags("countries"), args, 0, -1)
	if err != nil {
		return err
	}
	found := country.Search(strings.Join(pos, " "))
	if len(found) == 0 {
		return i18n.New("ничего не найдено")
	}
	for _, c := range found {
		fmt.Printf("%s  %s\n", c.Code, c.Name())
	}
	return nil
}

func cmdUnassign(args []string) error {
	pos, err := parse(flags("unassign"), args, 1, -1)
	if err != nil {
		return err
	}
	ids, err := control.Assign(p, "", pos)
	if err == nil {
		fmt.Println(i18n.T("удалено:"), strings.Join(ids, ", "))
	}
	return err
}

// cmdTunnels показывает, что назначено каждому профилю и какой туннель поднят.
func cmdTunnels(args []string) error {
	if _, err := parse(flags("tunnels"), args, 0, 0); err != nil {
		return err
	}
	list, err := p.ListProfiles()
	if err != nil {
		return err
	}
	r, err := config.Load(p.Rules())
	if err != nil {
		return err
	}
	st, err := status()
	if err != nil && !errors.Is(err, daemon.ErrNotRunning) {
		return err
	}
	active, _ := p.Active()
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, i18n.T("ПРОФИЛЬ\tСОСТОЯНИЕ\tЧТО ИДЁТ ЧЕРЕЗ НЕГО"))
	for _, n := range list {
		mark, what := " ", r.Assigned(n)
		if n == active {
			mark, what = "*", append([]string{modeName(r.Mode())}, what...)
		}
		fmt.Fprintf(w, "%s %s\t%s\t%s\n", mark, n, linkState(st, n), strings.Join(what, ", "))
	}
	return w.Flush()
}

func linkState(st *engine.Status, name string) string {
	if st == nil {
		return i18n.T("выключен")
	}
	shook := func(peers []tunnel.PeerStatus) string {
		if len(peers) == 0 {
			return i18n.T("ещё нет")
		}
		return i18n.T("рукопожатие") + " " + ago(peers[0].LastHandshake)
	}
	if st.Profile == name {
		return shook(st.Peers)
	}
	for _, x := range st.Extras {
		if x.Profile == name && x.Error != "" {
			return x.Error
		} else if x.Profile == name {
			return shook(x.Peers)
		}
	}
	return i18n.T("не используется")
}
