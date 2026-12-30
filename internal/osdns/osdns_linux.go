// Package osdns переключает системный DNS на локальный прокси и обратно.
package osdns

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"wgsplit/internal/config"
	"wgsplit/internal/i18n"
)

const (
	resolvConf = "/etc/resolv.conf"
	marker     = "# создано wgsplit"
)

type backup struct {
	Symlink string `json:"symlink,omitempty"`
	Content []byte `json:"content,omitempty"`
}

type Switch struct {
	iface    string
	state    string
	resolved bool
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// usesResolved: приложения действительно ходят через systemd-resolved.
func usesResolved() bool {
	b, err := os.ReadFile(resolvConf)
	if err != nil || !strings.Contains(string(b), "127.0.0.53") {
		return false
	}
	return exec.Command("resolvectl", "status").Run() == nil
}

// Apply направляет все системные запросы на server.
//
// С systemd-resolved DNS задаётся на самом TUN-интерфейсе с доменом "~.":
// если процесс погибнет, интерфейс исчезнет вместе с настройкой.
// Без resolved заменяется /etc/resolv.conf с сохранением оригинала.
func Apply(iface string, server netip.AddrPort, stateDir string) (*Switch, error) {
	s := &Switch{iface: iface, state: filepath.Join(stateDir, "dns-backup.json"), resolved: usesResolved()}
	if s.resolved {
		dns := server.Addr().String()
		if server.Port() != 53 {
			dns = server.String()
		}
		for _, a := range [][]string{
			{"dns", iface, dns}, {"domain", iface, "~."}, {"default-route", iface, "yes"},
			{"dnssec", iface, "no"}, {"dnsovertls", iface, "no"}, {"llmnr", iface, "no"}, {"mdns", iface, "no"},
		} {
			if err := run("resolvectl", a...); err != nil {
				_ = run("resolvectl", "revert", iface)
				return nil, err
			}
		}
		Flush()
		return s, nil
	}
	if server.Port() != 53 {
		return nil, i18n.New("без systemd-resolved dns.listen должен использовать порт 53")
	}
	var b backup
	if target, err := os.Readlink(resolvConf); err == nil {
		b.Symlink = target
	} else if b.Content, err = os.ReadFile(resolvConf); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	j, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	if err := config.WriteAtomic(s.state, j, 0o600); err != nil {
		return nil, err
	}
	text := i18n.Sprintf("%s: оригинал вернётся после wgsplit stop\nnameserver %s\noptions edns0\n", marker, server.Addr())
	if err := config.WriteAtomic(resolvConf, []byte(text), 0o644); err != nil {
		return nil, errors.Join(err, os.Remove(s.state))
	}
	Flush()
	return s, nil
}

// Refresh не нужен: настройка действует сразу на все сети.
func (s *Switch) Refresh() error { return nil }

func (s *Switch) Restore() error {
	if s.resolved {
		err := run("resolvectl", "revert", s.iface)
		Flush()
		return err
	}
	return Recover(filepath.Dir(s.state))
}

// Recover возвращает /etc/resolv.conf после аварийного завершения. Если файл
// с тех пор переписала другая программа, он не трогается.
func Recover(stateDir string) error {
	state := filepath.Join(stateDir, "dns-backup.json")
	j, err := os.ReadFile(state)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var b backup
	if err := json.Unmarshal(j, &b); err != nil {
		return err
	}
	if cur, err := os.ReadFile(resolvConf); err == nil && strings.HasPrefix(string(cur), marker) {
		if b.Symlink != "" {
			tmp := resolvConf + ".wgsplit"
			_ = os.Remove(tmp)
			if err := os.Symlink(b.Symlink, tmp); err != nil {
				return err
			}
			if err := os.Rename(tmp, resolvConf); err != nil {
				return err
			}
		} else if err := config.WriteAtomic(resolvConf, b.Content, 0o644); err != nil {
			return err
		}
	}
	Flush()
	return os.Remove(state)
}

// Flush сбрасывает системный DNS-кеш, если он есть.
func Flush() { _ = exec.Command("resolvectl", "flush-caches").Run() }
