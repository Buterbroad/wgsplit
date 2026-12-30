// Package osdns переключает системный DNS на локальный прокси и обратно.
package osdns

import (
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strings"

	"wgsplit/internal/i18n"
)

type Switch struct{ dns *serviceDNS }

func networksetup(args ...string) (string, error) {
	out, err := exec.Command("/usr/sbin/networksetup", args...).CombinedOutput()
	text := strings.TrimSpace(string(out))
	// Часть ошибок networksetup печатает, но завершается с кодом 0.
	if err == nil && strings.Contains(text, "** Error") {
		err = i18n.New("ошибка")
	}
	if err != nil {
		return text, fmt.Errorf("networksetup %s: %w: %s", args[0], err, text)
	}
	return text, nil
}

func newDNS(server, stateDir string) *serviceDNS {
	return &serviceDNS{run: networksetup, server: server, state: filepath.Join(stateDir, "dns-backup.json")}
}

// Apply указывает прокси DNS-сервером во всех сетевых службах, как wg-quick.
func Apply(_ string, server netip.AddrPort, stateDir string) (*Switch, error) {
	if server.Port() != 53 {
		return nil, i18n.New("на macOS dns.listen должен использовать порт 53")
	}
	s := &Switch{newDNS(server.Addr().String(), stateDir)}
	if err := s.dns.apply(); err != nil {
		return nil, errors.Join(err, s.dns.restore())
	}
	Flush()
	return s, nil
}

// Refresh подхватывает сетевые службы, появившиеся после запуска.
func (s *Switch) Refresh() error { return s.dns.apply() }

func (s *Switch) Restore() error {
	defer Flush()
	return s.dns.restore()
}

// Recover возвращает DNS после аварийного завершения.
func Recover(stateDir string) error {
	defer Flush()
	return newDNS("", stateDir).restore()
}

// Flush сбрасывает системный DNS-кеш.
func Flush() {
	_ = exec.Command("/usr/bin/dscacheutil", "-flushcache").Run()
	_ = exec.Command("/usr/bin/killall", "-HUP", "mDNSResponder").Run()
}
