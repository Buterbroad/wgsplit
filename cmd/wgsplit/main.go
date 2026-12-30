// Команда wgsplit направляет в WireGuard только трафик выбранных доменов.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/miekg/dns"

	"wgsplit/internal/config"
	"wgsplit/internal/control"
	"wgsplit/internal/daemon"
	"wgsplit/internal/engine"
	"wgsplit/internal/i18n"
	"wgsplit/internal/logx"
	"wgsplit/internal/match"
	"wgsplit/internal/osdns"
	"wgsplit/internal/paths"
	"wgsplit/internal/policy"
	"wgsplit/internal/routes"
	"wgsplit/internal/service"
	"wgsplit/internal/version"
)

var p = paths.Default()

// extra — внутренние команды отдельных ОС, которых нет в справке.
var extra map[string]func([]string) error

func main() {
	p.LoadLanguage()
	if len(os.Args) < 2 {
		fmt.Print(i18n.T("@usage"))
		return
	}
	cmd, args := os.Args[1], os.Args[2:]
	cmds := map[string]func([]string) error{
		"import": cmdImport, "profiles": cmdProfiles, "use": cmdUse, "start": cmdStart, "stop": cmdStop,
		"restart": cmdRestart, "status": cmdStatus, "logs": cmdLogs,
		"add-domain":    func(a []string) error { return editDomains(a, true) },
		"remove-domain": func(a []string) error { return editDomains(a, false) },
		"enable":        func(a []string) error { return toggle(a, true) },
		"disable":       func(a []string) error { return toggle(a, false) },
		"domains":       cmdDomains, "check": cmdCheck, "reload": cmdReload,
		"all-traffic": cmdAllTraffic, "mode": cmdMode, "services": cmdServices,
		"add-service":    func(a []string) error { return editServices(a, true) },
		"remove-service": func(a []string) error { return editServices(a, false) },
		"assign":         cmdAssign, "unassign": cmdUnassign, "tunnels": cmdTunnels, "countries": cmdCountries,
		"service": cmdService, "language": cmdLanguage, "recover": cmdRecover, "run": cmdRun,
	}
	maps.Copy(cmds, extra)
	switch cmd {
	case "version", "-v", "--version": // не трогает настройки, права не нужны
		v := version.Get()
		fmt.Println("wgsplit", v.Version)
		if v.Commit != "" {
			fmt.Println("commit:", v.Commit)
		}
		fmt.Printf("%s, Go %s\n%s\n", v.Platform, v.Go, v.Repo)
		return
	}
	f, ok := cmds[cmd]
	if !ok {
		fmt.Print(i18n.T("@usage"))
		if cmd != "help" && cmd != "-h" && cmd != "--help" {
			os.Exit(2)
		}
		return
	}
	var err error
	if cmd != "countries" { // справочник ничего не меняет, права ему не нужны
		if err = paths.RequireAdmin(); err == nil {
			err = p.Prepare()
		}
	}
	if err == nil {
		err = f(args)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, i18n.T("ошибка:"), err)
		os.Exit(1)
	}
}

// parse разрешает флаги и до, и после позиционных аргументов.
func parse(fs *flag.FlagSet, args []string, minArgs, maxArgs int) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(pos) < minArgs || (maxArgs >= 0 && len(pos) > maxArgs) {
		return nil, i18n.New("неверное число аргументов, справка: wgsplit help")
	}
	return pos, nil
}

func flags(name string) *flag.FlagSet { return flag.NewFlagSet(name, flag.ContinueOnError) }

func call(method, path string, in any) ([]byte, error) { return daemon.Call(p, method, path, in) }

func cmdImport(args []string) error {
	fs := flags("import")
	name := fs.String("name", "", i18n.T("имя профиля"))
	force := fs.Bool("force", false, i18n.T("заменить существующий"))
	pos, err := parse(fs, args, 1, 1)
	if err != nil {
		return err
	}
	if *name == "" {
		*name = strings.TrimSuffix(filepath.Base(pos[0]), filepath.Ext(pos[0]))
	}
	if _, err := p.Profile(*name); err != nil {
		return i18n.Errorf("%w; задайте другое через --name", err)
	}
	text, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	c, selected, err := control.Import(p, text, *name, *force)
	if err != nil {
		return fmt.Errorf("%s: %w", pos[0], err)
	}
	for _, w := range c.Warnings {
		fmt.Println(i18n.T("внимание:"), w)
	}
	if !slices.ContainsFunc(c.Addresses, func(a netip.Addr) bool { return a.Is6() }) {
		fmt.Println(i18n.T("в конфиге нет IPv6: AAAA-записи целевых доменов будут скрываться"))
	}
	fmt.Println(i18n.T("профиль добавлен:"), *name)
	if selected {
		fmt.Println(i18n.T("профиль выбран как активный"))
	}
	return nil
}

func cmdProfiles(args []string) error {
	if _, err := parse(flags("profiles"), args, 0, 0); err != nil {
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
	active, _ := p.Active()
	for _, n := range list {
		mark := " "
		if n == active {
			mark = "*"
		}
		if t := r.Assigned(n); len(t) > 0 {
			n += ": " + strings.Join(t, ", ")
		}
		fmt.Println(mark, n)
	}
	return nil
}

func cmdUse(args []string) error {
	pos, err := parse(flags("use"), args, 1, 1)
	if err != nil {
		return err
	}
	return use(pos[0])
}

func use(name string) error {
	err := control.Use(p, name)
	if err == nil {
		fmt.Println(i18n.T("активный профиль:"), name)
	}
	return err
}

func cmdStart(args []string) error {
	pos, err := parse(flags("start"), args, 0, 1)
	if err != nil {
		return err
	}
	_, err = call(http.MethodGet, "/status", nil)
	running := err == nil
	if len(pos) == 1 {
		if err := use(pos[0]); err != nil {
			return err
		}
	}
	if running {
		fmt.Println(i18n.T("wgsplit уже работает"))
		return nil
	}
	if _, err := p.Active(); err != nil {
		return err
	}
	if !service.Installed() {
		fmt.Println(i18n.T("служба не установлена (wgsplit service install), работаю в этом окне; Ctrl+C — остановка"))
		return cmdRun(nil)
	}
	if err := service.Start(); err != nil {
		return err
	}
	fmt.Println(i18n.T("wgsplit запущен. Перезапустите браузер, чтобы сбросить его DNS-кеш и старые соединения."))
	return nil
}

func cmdStop(args []string) error {
	if _, err := parse(flags("stop"), args, 0, 0); err != nil {
		return err
	}
	if err := control.Stop(p); err != nil {
		return err
	}
	fmt.Println(i18n.T("wgsplit остановлен, системный DNS возвращён"))
	return nil
}

func cmdRestart(args []string) error {
	if err := cmdStop(args); err != nil && !errors.Is(err, daemon.ErrNotRunning) {
		return err
	}
	return cmdStart(nil)
}

func editDomains(args []string, add bool) error {
	pos, err := parse(flags("domain"), args, 1, -1)
	if err != nil {
		return err
	}
	var changed []string
	if err := control.EditRules(p, func(path string) (err error) {
		changed, err = config.EditDomains(path, pos, add)
		return err
	}); err != nil {
		return err
	}
	if len(changed) == 0 {
		if add {
			fmt.Println(i18n.T("эти домены уже есть в custom_domains"))
			return nil
		}
		return i18n.New("таких доменов нет в custom_domains; домены сервисов выключаются командой disable")
	}
	verb := i18n.T("добавлено:")
	if !add {
		verb = i18n.T("удалено:")
	}
	fmt.Println(verb, strings.Join(changed, ", "))
	return nil
}

// toggle включает и выключает сервисы и отдельные правила.
func toggle(args []string, on bool) error {
	pos, err := parse(flags("toggle"), args, 1, -1)
	if err != nil {
		return err
	}
	if err := control.EditRules(p, func(path string) error {
		for _, n := range pos {
			err := control.Toggle(p, path, n, on)
			if err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	fmt.Println(map[bool]string{true: i18n.T("включено:"), false: i18n.T("выключено:")}[on], strings.Join(pos, ", "))
	return nil
}

func cmdReload(args []string) error {
	if _, err := parse(flags("reload"), args, 0, 0); err != nil {
		return err
	}
	if _, err := call(http.MethodPost, "/reload", nil); err != nil {
		return err
	}
	fmt.Println(i18n.T("правила применены"))
	return nil
}

func cmdDomains(args []string) error {
	if _, err := parse(flags("domains"), args, 0, 0); err != nil {
		return err
	}
	r, err := config.Load(p.Rules())
	if err != nil {
		return err
	}
	for _, d := range r.Domains() {
		fmt.Println(d)
	}
	if len(r.Services) == 0 {
		return nil
	}
	b, err := openBase()
	if err != nil {
		return err
	}
	for _, id := range r.Services {
		for _, x := range policy.Active(r, b.Rules(id)) {
			fmt.Printf("%s: %s\n", id, x)
		}
	}
	return nil
}

func cmdCheck(args []string) error {
	pos, err := parse(flags("check"), args, 1, 1)
	if err != nil {
		return err
	}
	host, err := match.Normalize(pos[0])
	if err != nil {
		return err
	}
	r, err := config.Load(p.Rules())
	if err != nil {
		return err
	}
	active, _ := p.Active()
	pol, err := policy.New(r, active, openBase)
	if err != nil {
		return err
	}
	switch d := pol.Decide(host); {
	case d.Action == policy.ByIP:
		i18n.Printf("%s: путь зависит от страны адреса\n", host)
	case d.Action == policy.Tunnel && d.Tunnel != "":
		i18n.Printf("%s: в туннель %s, правило %s\n", host, d.Tunnel, d.Rule)
	case d.Action == policy.Tunnel && d.Rule != "":
		i18n.Printf("%s: в туннель, правило %s\n", host, d.Rule)
	case d.Action == policy.Tunnel:
		i18n.Printf("%s: в туннель вместе со всем трафиком\n", host)
	case d.Rule != "":
		i18n.Printf("%s: напрямую, правило %s\n", host, d.Rule)
	default:
		i18n.Printf("%s: напрямую, правил нет\n", host)
	}
	path := func(ip net.IP) string {
		if a, ok := netip.AddrFromSlice(ip); ok {
			if t, in, _ := pol.Route(host, a.Unmap()); in && t != "" {
				return i18n.T("туннель") + " " + t
			} else if in {
				return i18n.T("туннель")
			}
		}
		return i18n.T("напрямую")
	}
	st, err := status()
	if err != nil {
		return err
	}
	for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(host), t)
		a, _, err := (&dns.Client{Timeout: 8 * time.Second}).Exchange(q, st.DNSListen)
		if err != nil {
			return err
		}
		n := 0
		for _, rr := range a.Answer {
			switch v := rr.(type) {
			case *dns.A:
				fmt.Printf("  A     %s  %s\n", v.A, path(v.A))
				n++
			case *dns.AAAA:
				fmt.Printf("  AAAA  %s  %s\n", v.AAAA, path(v.AAAA))
				n++
			}
		}
		if n == 0 {
			i18n.Printf("  %-5s нет записей (%s)\n", dns.TypeToString[t], dns.RcodeToString[a.Rcode])
		}
	}
	return nil
}

func status() (*engine.Status, error) {
	b, err := call(http.MethodGet, "/status", nil)
	if err != nil {
		return nil, err
	}
	s := new(engine.Status)
	return s, json.Unmarshal(b, s)
}

func size(n uint64) string {
	f, u := float64(n), 0
	units := []string{"Б", "КиБ", "МиБ", "ГиБ", "ТиБ"}
	for f >= 1024 && u < len(units)-1 {
		f /= 1024
		u++
	}
	if u == 0 {
		return i18n.Sprintf("%d Б", n)
	}
	return fmt.Sprintf("%.1f %s", f, i18n.T(units[u]))
}

func ago(t time.Time) string {
	if t.IsZero() {
		return i18n.T("ещё нет")
	}
	return time.Since(t).Round(time.Second).String() + i18n.T(" назад")
}

func render(s *engine.Status, limit int) string {
	var b strings.Builder
	yes := map[bool]string{true: i18n.T("да"), false: i18n.T("нет")}
	i18n.Fprintf(&b, "Профиль %s (%s), интерфейс %s, работает %s\n", s.Profile, s.Protocol, s.Interface, time.Since(s.Started).Round(time.Second))
	i18n.Fprintf(&b, "В туннеле: IPv4 %s, IPv6 %s. Правил: %d\n", yes[s.IPv4], yes[s.IPv6], s.Rules)
	i18n.Fprintf(&b, "Режим: %s\n", modeName(s.Mode))
	for _, pr := range s.Peers {
		i18n.Fprintf(&b, "Сервер %s: рукопожатие %s, отправлено %s, получено %s\n", pr.Endpoint, ago(pr.LastHandshake), size(pr.TxBytes), size(pr.RxBytes))
	}
	for _, x := range s.Extras {
		b.WriteString("\n")
		i18n.Fprintf(&b, "Туннель %s: %s\n", x.Profile, strings.Join(x.Targets, ", "))
		if x.Error != "" {
			i18n.Fprintf(&b, "  не поднят: %s\n", x.Error)
		}
		for _, pr := range x.Peers {
			b.WriteString("  ")
			i18n.Fprintf(&b, "Сервер %s: рукопожатие %s, отправлено %s, получено %s\n", pr.Endpoint, ago(pr.LastHandshake), size(pr.TxBytes), size(pr.RxBytes))
		}
	}
	if len(s.Extras) > 0 {
		b.WriteString("\n")
	}
	i18n.Fprintf(&b, "DNS: запросов %d, в туннель %d, скрыто AAAA/A %d, ошибок %d\n\n", s.DNS.Queries, s.DNS.Tunneled, s.DNS.Blocked, s.DNS.Failed)

	if s.Direct > 0 {
		i18n.Fprintf(&b, "Адресов с отдельным маршрутом мимо туннеля: %d\n\n", s.Direct)
	}
	many := len(s.Extras) > 0
	static, dynamic := map[string]int{}, s.Routes[:0:0]
	for _, r := range s.Routes {
		for _, o := range r.Owners {
			if many {
				o = r.Tunnel + ": " + o
			}
			static[o]++
		}
		if len(r.Domains) > 0 {
			dynamic = append(dynamic, r)
		}
	}
	slices.SortStableFunc(dynamic, func(a, b routes.Info) int { return b.LastSeen.Compare(a.LastSeen) })
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, i18n.T("IP\tПАКЕТЫ\tОТПР.\tПОЛУЧ.\tДОМЕНЫ"))
	for i, r := range dynamic {
		if limit > 0 && i == limit {
			i18n.Fprintf(w, "… ещё %d\n", len(dynamic)-limit)
			break
		}
		names := strings.Join(r.Domains[:min(3, len(r.Domains))], ", ")
		if n := len(r.Domains) - 3; n > 0 {
			names += i18n.Sprintf(" и ещё %d", n)
		}
		if many {
			names = "[" + r.Tunnel + "] " + names
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", r.Prefix.Addr(), ago(r.LastSeen), size(r.TxBytes), size(r.RxBytes), names)
	}
	w.Flush()
	if len(static) > 0 {
		b.WriteString(i18n.T("\nПостоянные маршруты:\n"))
		owners := make([]string, 0, len(static))
		for o := range static {
			owners = append(owners, o)
		}
		slices.Sort(owners)
		for _, o := range owners {
			fmt.Fprintf(&b, "  %s: %d\n", o, static[o])
		}
	}
	return b.String()
}

func cmdStatus(args []string) error {
	fs := flags("status")
	watch := fs.Bool("w", false, i18n.T("обновлять каждую секунду"))
	raw := fs.Bool("json", false, i18n.T("вывод JSON"))
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	if *raw {
		b, err := call(http.MethodGet, "/status", nil)
		if err == nil {
			_, err = os.Stdout.Write(b)
		}
		return err
	}
	if !*watch {
		s, err := status()
		if err == nil {
			fmt.Print(render(s, 0))
		}
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	enableANSI()
	for {
		text := i18n.T("wgsplit не запущен\n")
		s, err := status()
		if err == nil {
			text = render(s, 25)
		} else if !errors.Is(err, daemon.ErrNotRunning) {
			return err
		}
		fmt.Print("\x1b[H\x1b[2J", text, i18n.T("\nCtrl+C — выход\n"))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
	}
}

func cmdLogs(args []string) error {
	fs := flags("logs")
	follow := fs.Bool("f", false, i18n.T("ждать новые строки"))
	n := fs.Int("n", 100, i18n.T("число строк"))
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return logx.Tail(ctx, p.Log, *n, *follow, os.Stdout)
}

func cmdService(args []string) error {
	pos, err := parse(flags("service"), args, 1, 1)
	if err != nil {
		return err
	}
	switch pos[0] {
	case "install":
		self, err := os.Executable()
		if err != nil {
			return err
		}
		bin, err := service.Install(self)
		if err == nil && !p.LoadLanguage() { // у службы нет языка пользователя
			err = p.SetLanguage(i18n.Current())
		}
		if err == nil {
			i18n.Printf("служба установлена, программа: %s\nзапуск: wgsplit start\n", bin)
		}
		return err
	case "uninstall":
		if err := service.Uninstall(); err != nil {
			return err
		}
		fmt.Println(i18n.T("служба удалена, конфиги остались в"), p.Config)
		return nil
	}
	return i18n.New("ожидалось install или uninstall")
}

func cmdLanguage(args []string) error {
	pos, err := parse(flags("language"), args, 0, 1)
	if err != nil {
		return err
	}
	if len(pos) == 1 {
		if err := p.SetLanguage(strings.ToLower(pos[0])); err != nil {
			return err
		}
		_, _ = call(http.MethodGet, "/status", nil) // служба перечитает язык
	}
	for _, l := range i18n.Languages() {
		mark := " "
		if l.Code == i18n.Current() {
			mark = "*"
		}
		fmt.Println(mark, l.Code, l.Name)
	}
	return nil
}

func cmdRecover(args []string) error {
	if _, err := parse(flags("recover"), args, 0, 0); err != nil {
		return err
	}
	if _, err := call(http.MethodGet, "/status", nil); err == nil {
		return i18n.New("wgsplit работает; сначала выполните wgsplit stop")
	}
	return errors.Join(osdns.Recover(p.State), engine.Recover(p.State))
}

func cmdRun(args []string) error {
	fs := flags("run")
	debug := fs.Bool("debug", false, i18n.T("подробный журнал"))
	if _, err := parse(fs, args, 0, 0); err != nil {
		return err
	}
	log, closeLog, err := logx.New(p.Log, *debug)
	if err != nil {
		return err
	}
	defer closeLog()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = service.Main(ctx, func(ctx context.Context, ready func()) error {
		return daemon.Run(ctx, p, log, ready)
	})
	if err != nil {
		log.Error("завершение с ошибкой", "err", err)
	}
	return err
}
