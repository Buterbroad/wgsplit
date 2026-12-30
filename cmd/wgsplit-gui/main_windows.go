// Команда wgsplit-gui — окно управления wgsplit для Windows.
package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	syswin "golang.org/x/sys/windows"

	"wgsplit/internal/gui"
	"wgsplit/internal/i18n"
	"wgsplit/internal/paths"
)

// messages — окна Wails до загрузки интерфейса; по умолчанию они английские.
func messages() *windows.Messages {
	return &windows.Messages{
		InstallationRequired: i18n.T("Для окна wgsplit нужен Microsoft Edge WebView2. Нажмите OK, чтобы скачать и установить его. Установка идёт без окна, подождите немного."),
		UpdateRequired:       i18n.T("Microsoft Edge WebView2 устарел. Нажмите OK, чтобы скачать и установить обновление. Установка идёт без окна, подождите немного."),
		MissingRequirements:  i18n.T("wgsplit: нужен WebView2"),
		Webview2NotInstalled: i18n.T("WebView2 не установлен"),
		Error:                i18n.T("Ошибка wgsplit"),
		FailedToInstall:      i18n.T("WebView2 не установился. Попробуйте ещё раз."),
		DownloadPage:         i18n.T("Для окна wgsplit нужен Microsoft Edge WebView2. Нажмите OK, чтобы открыть страницу загрузки. Минимальная версия: "),
		PressOKToInstall:     i18n.T("Нажмите OK, чтобы установить."),
		ContactAdmin:         i18n.T("Для окна wgsplit нужен Microsoft Edge WebView2."),
		InvalidFixedWebview2: i18n.T("Указанная версия WebView2 не подходит."),
		WebView2ProcessCrash: i18n.T("Процесс WebView2 аварийно завершился. Запустите окно wgsplit заново: туннель продолжает работать."),
	}
}

func fatal(err error) {
	text, _ := syscall.UTF16PtrFromString(err.Error())
	title, _ := syscall.UTF16PtrFromString("wgsplit")
	_, _ = syswin.MessageBox(0, text, title, syswin.MB_ICONERROR)
	os.Exit(1)
}

func main() {
	p := paths.Default()
	p.LoadLanguage()
	err := paths.RequireAdmin()
	if err == nil {
		err = p.Prepare()
	}
	if err != nil {
		fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		fatal(err)
	}
	checker := slices.Contains(os.Args[1:], "--check")
	app := gui.New(p, filepath.Join(filepath.Dir(self), "wgsplit.exe"))
	app.CheckerOnly = checker

	var ctx context.Context
	app.PickFiles = func() ([]string, error) {
		return runtime.OpenMultipleFilesDialog(ctx, runtime.OpenDialogOptions{
			Title:   i18n.T("Конфиги туннеля"),
			Filters: []runtime.FileFilter{{DisplayName: i18n.T("WireGuard и AmneziaWG (*.conf, *.vpn)"), Pattern: "*.conf;*.vpn"}},
		})
	}
	app.OpenChecker = func() error { return exec.Command(self, "--check").Start() }
	app.OnTop = func(on bool) { runtime.WindowSetAlwaysOnTop(ctx, on) }

	title, id, width, height := "wgsplit", "wgsplit-gui-main", 980, 720
	if checker {
		title, id, width, height = i18n.T("wgsplit — проверка"), "wgsplit-gui-check", 620, 640
	}
	data, err := os.UserCacheDir()
	if err != nil {
		fatal(err)
	}
	err = wails.Run(&options.App{
		Title: title, Width: width, Height: height, MinWidth: 520, MinHeight: 480,
		AssetServer: &assetserver.Options{Assets: gui.Assets()},
		OnStartup:   func(c context.Context) { ctx = c },
		Bind:        []any{app},
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: id,
			OnSecondInstanceLaunch: func(options.SecondInstanceData) {
				runtime.WindowUnminimise(ctx)
				runtime.WindowShow(ctx)
			},
		},
		Windows: &windows.Options{
			Theme:               windows.SystemDefault,
			Messages:            messages(),
			WebviewUserDataPath: filepath.Join(data, "wgsplit", id),
		},
	})
	if err != nil {
		fatal(err)
	}
}
