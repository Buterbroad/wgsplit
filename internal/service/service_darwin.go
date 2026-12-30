// Package service управляет системной службой.
package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"wgsplit/internal/config"
	"wgsplit/internal/i18n"
)

const (
	label     = "wgsplit"
	target    = "system/" + label
	plistPath = "/Library/LaunchDaemons/" + label + ".plist"
	// /usr/local/bin после установки Homebrew на Intel доступен пользователю
	// на запись, поэтому программа службы лежит отдельно, а там только ссылка.
	binPath  = "/Library/PrivilegedHelperTools/wgsplit"
	linkPath = "/usr/local/bin/wgsplit"

	readyFile  = "/var/run/wgsplit/ready"
	failedFile = "/var/run/wgsplit/failed"
)

const plist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + label + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + binPath + `</string>
		<string>run</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ThrottleInterval</key>
	<integer>5</integer>
	<key>Umask</key>
	<integer>63</integer>
</dict>
</plist>
`

func launchctl(args ...string) error {
	out, err := exec.Command("/bin/launchctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launchctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func loaded() bool { return launchctl("print", target) == nil }

// unload выгружает службу и ждёт этого: bootout завершается раньше неё.
func unload() error {
	if !loaded() {
		return nil
	}
	err := launchctl("bootout", target)
	for range 150 {
		if !loaded() {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.Join(i18n.New("служба не остановилась за 30 секунд"), err)
}

func Installed() bool {
	_, err := os.Stat(plistPath)
	return err == nil
}

// Binary — программа, которую запускает служба.
func Binary() (string, error) { return binPath, nil }

// Install копирует программу self и включает автозапуск при загрузке.
func Install(self string) (string, error) {
	self, err := filepath.EvalSymlinks(self)
	if err != nil {
		return "", err
	}
	if self != binPath {
		b, err := os.ReadFile(self)
		if err != nil {
			return "", err
		}
		if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
			return "", err
		}
		if err := config.WriteAtomic(binPath, b, 0o755); err != nil {
			return "", err
		}
	}
	if err := unload(); err != nil {
		return "", err
	}
	if err := config.WriteAtomic(plistPath, []byte(plist), 0o644); err != nil {
		return "", err
	}
	if err := launchctl("enable", target); err != nil {
		return "", err
	}
	// Ссылка нужна только для удобства в терминале; чужой файл не трогаем.
	if st, err := os.Lstat(linkPath); err != nil || st.Mode()&os.ModeSymlink != 0 {
		_ = os.Remove(linkPath)
		_ = os.MkdirAll(filepath.Dir(linkPath), 0o755)
		_ = os.Symlink(binPath, linkPath)
	}
	return binPath, nil
}

func Uninstall() error {
	if !Installed() {
		return i18n.New("служба не установлена")
	}
	if err := unload(); err != nil {
		return err
	}
	if t, err := os.Readlink(linkPath); err == nil && t == binPath {
		_ = os.Remove(linkPath)
	}
	if err := os.Remove(binPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Remove(plistPath)
}

// Start запускает службу и ждёт, пока туннель поднимется или откажет.
func Start() error {
	_ = os.Remove(readyFile)
	_ = os.Remove(failedFile)
	var err error
	if loaded() {
		err = launchctl("kickstart", target)
	} else {
		err = launchctl("bootstrap", "system", plistPath)
	}
	if err != nil {
		return err
	}
	for range 450 {
		if _, err := os.Stat(readyFile); err == nil {
			return nil
		}
		if _, err := os.Stat(failedFile); err == nil {
			// Иначе launchd повторял бы запуск; при загрузке ОС повторы остаются.
			return errors.Join(i18n.New("туннель не запустился, причина: wgsplit logs"), Stop())
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.Join(i18n.New("туннель не запустился за 90 секунд, причина: wgsplit logs"), Stop())
}

// Stop останавливает службу до следующей загрузки ОС или команды start.
func Stop() error { return unload() }

// Main запускает run и отмечает для Start, чем закончился запуск.
func Main(ctx context.Context, run func(ctx context.Context, ready func()) error) error {
	_ = os.Remove(readyFile)
	_ = os.Remove(failedFile)
	mark := func(name string) {
		_ = os.WriteFile(name, nil, 0o600)
	}
	err := run(ctx, func() { mark(readyFile) })
	if err != nil {
		mark(failedFile)
	}
	return err
}
