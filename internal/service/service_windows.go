// Package service управляет системной службой.
package service

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"wgsplit/internal/i18n"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const name = "wgsplit"

func open() (*mgr.Mgr, *mgr.Service, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, nil, err
	}
	s, err := m.OpenService(name)
	if err != nil {
		m.Disconnect()
		return nil, nil, err
	}
	return m, s, nil
}

func Installed() bool {
	m, s, err := open()
	if err != nil {
		return false
	}
	s.Close()
	m.Disconnect()
	return true
}

// Binary — программа, которую запускает служба.
func Binary() (string, error) {
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	return filepath.Join(pf, "wgsplit", "wgsplit.exe"), err
}

// copyFile повторяет попытки: сразу после остановки службы файл ещё занят.
func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if old, err := os.ReadFile(dst); err == nil && bytes.Equal(old, b) {
		return nil
	}
	for range 20 {
		if err = os.WriteFile(dst, b, 0o755); err == nil {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return err
}

func shortcutPath() (string, error) {
	menu, err := windows.KnownFolderPath(windows.FOLDERID_CommonPrograms, 0)
	return filepath.Join(menu, "wgsplit.lnk"), err
}

// shortcut создаёт ярлык окна в меню «Пуск».
func shortcut(target string) error {
	lnk, err := shortcutPath()
	if err != nil {
		return err
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"$s=(New-Object -ComObject WScript.Shell).CreateShortcut("+quote(lnk)+"); $s.TargetPath="+quote(target)+"; $s.Save()")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return cmd.Run()
}

// Install копирует программу self и wintun.dll в Program Files: служба работает
// от SYSTEM, поэтому её файлы не должны лежать там, куда пишет обычный
// пользователь. Если рядом есть wgsplit-gui.exe, копируется и он.
func Install(self string) (string, error) {
	bin, err := Binary()
	if err != nil {
		return "", err
	}
	src, dir := filepath.Dir(self), filepath.Dir(bin)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	if !strings.EqualFold(src, dir) {
		if err := copyFile(filepath.Join(src, "wintun.dll"), filepath.Join(dir, "wintun.dll")); err != nil {
			return "", i18n.Errorf("%w (wintun.dll должен лежать рядом с wgsplit.exe)", err)
		}
		if err := copyFile(self, bin); err != nil {
			return "", i18n.Errorf("%w (если служба работает, сначала остановите её)", err)
		}
		gui := filepath.Join(src, "wgsplit-gui.exe")
		if _, err := os.Stat(gui); err == nil {
			if err := copyFile(gui, filepath.Join(dir, "wgsplit-gui.exe")); err != nil {
				return "", err
			}
			// Без ярлыка окно всё равно работает, поэтому ошибка не критична.
			_ = shortcut(filepath.Join(dir, "wgsplit-gui.exe"))
		}
	}
	m, err := mgr.Connect()
	if err != nil {
		return "", err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		s, err = m.CreateService(name, bin, mgr.Config{
			DisplayName:  "wgsplit",
			Description:  i18n.T("Раздельное туннелирование WireGuard по доменам"),
			StartType:    mgr.StartAutomatic,
			Dependencies: []string{"Tcpip", "Dnscache", "Nsi"},
		}, "run")
		if err != nil {
			return "", err
		}
	}
	defer s.Close()
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}}, 86400); err != nil {
		return "", err
	}
	return bin, s.SetRecoveryActionsOnNonCrashFailures(true)
}

func wait(s *mgr.Service, want svc.State) error {
	for range 180 {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == want {
			return nil
		}
		if want == svc.Running && st.State == svc.Stopped {
			return i18n.New("служба не запустилась, причина: wgsplit logs")
		}
		time.Sleep(500 * time.Millisecond)
	}
	return i18n.New("служба не ответила за 90 секунд")
}

func Uninstall() error {
	m, s, err := open()
	if err != nil {
		return i18n.New("служба не установлена")
	}
	defer m.Disconnect()
	defer s.Close()
	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err != nil {
			return err
		}
		if err := wait(s, svc.Stopped); err != nil {
			return err
		}
	}
	if lnk, err := shortcutPath(); err == nil {
		_ = os.Remove(lnk)
	}
	return s.Delete()
}

func Start() error {
	m, s, err := open()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	defer s.Close()
	if st, err := s.Query(); err == nil && st.State == svc.StopPending {
		if err := wait(s, svc.Stopped); err != nil {
			return err
		}
	}
	if err := s.Start(); err != nil {
		return err
	}
	return wait(s, svc.Running)
}

// Stop вызывается, когда процесс не отвечает: останавливает службу, если она
// ещё запускается.
func Stop() error {
	m, s, err := open()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	defer s.Close()
	st, err := s.Query()
	if err != nil || st.State == svc.Stopped {
		return err
	}
	if st.State != svc.StopPending {
		if _, err := s.Control(svc.Stop); err != nil {
			return err
		}
	}
	return wait(s, svc.Stopped)
}

type handler struct {
	ctx context.Context
	run func(context.Context, func()) error
	err error
}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending, WaitHint: 90000}
	ctx, cancel := context.WithCancel(h.ctx)
	defer cancel()
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() { done <- h.run(ctx, func() { close(ready) }) }()
	for {
		select {
		case <-ready:
			ready = nil
			status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
		case h.err = <-done:
			status <- svc.Status{State: svc.StopPending}
			if h.err != nil {
				return true, 1
			}
			return false, 0
		case r := <-req:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 30000}
				cancel()
			}
		}
	}
}

// Main запускает run под диспетчером служб или как обычный процесс в консоли.
func Main(ctx context.Context, run func(ctx context.Context, ready func()) error) error {
	is, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !is {
		return run(ctx, func() {})
	}
	h := &handler{ctx: ctx, run: run}
	if err := svc.Run(name, h); err != nil {
		return err
	}
	return h.err
}
