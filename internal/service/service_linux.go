// Package service управляет системной службой.
package service

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"wgsplit/internal/config"
	"wgsplit/internal/i18n"
)

const (
	unitPath = "/etc/systemd/system/wgsplit.service"
	binPath  = "/usr/local/bin/wgsplit"
)

const unit = `[Unit]
Description=wgsplit: domain-based WireGuard split tunneling
Wants=network-online.target
After=network-online.target systemd-resolved.service
StartLimitIntervalSec=0

[Service]
Type=notify
ExecStart=` + binPath + ` run
ExecStopPost=-` + binPath + ` recover
Restart=on-failure
RestartSec=5
TimeoutStartSec=90
UMask=0077
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes

[Install]
WantedBy=multi-user.target
`

func systemctl(args ...string) error {
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %s", strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return nil
}

func Installed() bool {
	_, err := os.Stat(unitPath)
	return err == nil
}

// Binary — программа, которую запускает служба.
func Binary() (string, error) { return binPath, nil }

// Install копирует программу self в /usr/local/bin и включает автозапуск.
func Install(self string) (string, error) {
	var err error
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return "", err
	}
	if self != binPath {
		b, err := os.ReadFile(self)
		if err != nil {
			return "", err
		}
		if err := config.WriteAtomic(binPath, b, 0o755); err != nil {
			return "", err
		}
	}
	if err := config.WriteAtomic(unitPath, []byte(unit), 0o644); err != nil {
		return "", err
	}
	if err := systemctl("daemon-reload"); err != nil {
		return "", err
	}
	return binPath, systemctl("enable", "wgsplit.service")
}

func Uninstall() error {
	if !Installed() {
		return i18n.New("служба не установлена")
	}
	if err := systemctl("disable", "--now", "wgsplit.service"); err != nil {
		return err
	}
	if err := os.Remove(unitPath); err != nil {
		return err
	}
	return systemctl("daemon-reload")
}

func Start() error {
	if err := systemctl("start", "wgsplit.service"); err != nil {
		// Иначе systemd повторял бы запуск в фоне; при загрузке ОС повторы остаются.
		_ = Stop()
		return i18n.Errorf("%w\nпричина: wgsplit logs", err)
	}
	return nil
}

// Stop останавливает службу и отменяет запланированный перезапуск.
func Stop() error { return systemctl("stop", "wgsplit.service") }

// Main запускает run; на Linux служба — обычный процесс.
func Main(ctx context.Context, run func(ctx context.Context, ready func()) error) error {
	// Переменная убирается из окружения, чтобы её не унаследовал resolvectl.
	addr := os.Getenv("NOTIFY_SOCKET")
	_ = os.Unsetenv("NOTIFY_SOCKET")
	return run(ctx, func() { notifyReady(addr) })
}

// notifyReady сообщает systemd о готовности (протокол sd_notify).
func notifyReady(addr string) {
	if addr == "" {
		return
	}
	c, err := net.Dial("unixgram", addr)
	if err != nil {
		return
	}
	defer c.Close()
	_, _ = io.WriteString(c, "READY=1")
}
