// Команда wgsplit-gui — окно управления wgsplit для macOS.
package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"wgsplit/internal/gui"
	"wgsplit/internal/gui/remote"
	"wgsplit/internal/i18n"
)

func fatal(err error) {
	alert(err)
	os.Exit(1)
}

// alert показывает ошибку и тогда, когда окна ещё нет.
func alert(err error) {
	_ = exec.Command("/usr/bin/osascript", "-e", "on run argv", "-e",
		`display alert "wgsplit" message (item 1 of argv) as critical`, "-e", "end run", err.Error()).Run()
}

// elevate запускает помощника с правами root через штатный запрос пароля macOS.
// Пути передаются аргументами, а не подставляются в текст скрипта.
func elevate(helper string) func(string) error {
	return func(socket string) error {
		out, err := exec.Command("/usr/bin/osascript",
			"-e", "on run argv",
			"-e", `do shell script quoted form of (item 1 of argv) & " gui-helper " & quoted form of (item 2 of argv) & " >/dev/null 2>&1 &" with prompt (item 3 of argv) with administrator privileges`,
			"-e", "end run", helper, socket, i18n.T("wgsplit управляет туннелем и системным DNS.")).CombinedOutput()
		if err == nil {
			return nil
		}
		if strings.Contains(string(out), "-128") { // нажата «Отмена»
			return remote.ErrDenied
		}
		return i18n.Errorf("запрос прав администратора: %s", strings.TrimSpace(string(out)))
	}
}

func main() {
	remote.LoadLanguage()
	self, err := os.Executable()
	if err != nil {
		fatal(err)
	}
	helper := filepath.Join(filepath.Dir(self), "wgsplit")
	if _, err := os.Stat(helper); err != nil {
		fatal(i18n.New("в приложении нет программы wgsplit, соберите его заново: make mac-app"))
	}
	var ctx context.Context
	socket := ""
	title, id, width, height := "wgsplit", "wgsplit-gui-main", 980, 720
	if len(os.Args) == 3 && os.Args[1] == "--check" {
		socket = os.Args[2]
		title, id, width, height = i18n.T("wgsplit — проверка"), "wgsplit-gui-check", 620, 640
	}
	app, err := remote.New(remote.Window{
		Pick: func() ([]string, error) {
			return runtime.OpenMultipleFilesDialog(ctx, runtime.OpenDialogOptions{
				Title:   i18n.T("Конфиги туннеля"),
				Filters: []runtime.FileFilter{{DisplayName: i18n.T("WireGuard и AmneziaWG (*.conf, *.vpn)"), Pattern: "*.conf;*.vpn"}},
			})
		},
		OnTop: func(on bool) { runtime.WindowSetAlwaysOnTop(ctx, on) },
		Spawn: func(args ...string) error {
			c := exec.Command(self, args...)
			if err := c.Start(); err != nil {
				return err
			}
			go func() { _ = c.Wait() }()
			return nil
		},
	}, socket)
	if err != nil {
		fatal(err)
	}
	defer app.Close()
	err = wails.Run(&options.App{
		Title: title, Width: width, Height: height, MinWidth: 520, MinHeight: 480,
		AssetServer: &assetserver.Options{Assets: gui.Assets()},
		OnStartup: func(c context.Context) {
			ctx = c
			if socket != "" {
				go func() {
					<-remote.Lost(app)
					runtime.Quit(ctx)
				}()
				return
			}
			go func() {
				if err := remote.Connect(app, elevate(helper)); err != nil {
					if !errors.Is(err, remote.ErrDenied) {
						alert(err)
					}
					runtime.Quit(ctx)
				}
			}()
		},
		OnShutdown: func(context.Context) { app.Close() },
		Bind:       []any{app},
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: id,
			OnSecondInstanceLaunch: func(options.SecondInstanceData) {
				runtime.WindowUnminimise(ctx)
				runtime.WindowShow(ctx)
			},
		},
	})
	if err != nil {
		fatal(err)
	}
}
