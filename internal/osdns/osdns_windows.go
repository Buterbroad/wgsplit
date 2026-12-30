// Package osdns переключает системный DNS на локальный прокси и обратно.
package osdns

import (
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"

	"wgsplit/internal/i18n"

	"golang.org/x/sys/windows"
)

const ruleComment = "wgsplit"

type Switch struct{}

func powershell(script string) error {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-Command", "$ErrorActionPreference='Stop'; "+script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("powershell: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Apply создаёт правило NRPT для корневой зоны ".": служба DNS-клиента
// отправляет все запросы на прокси независимо от DNS на сетевых адаптерах.
func Apply(_ string, server netip.AddrPort, stateDir string) (*Switch, error) {
	if server.Port() != 53 {
		return nil, i18n.New("на Windows dns.listen должен использовать порт 53")
	}
	if err := Recover(stateDir); err != nil {
		return nil, err
	}
	err := powershell(fmt.Sprintf(
		"Add-DnsClientNrptRule -Namespace '.' -NameServers '%s' -Comment '%s'; Clear-DnsClientCache", server.Addr(), ruleComment))
	if err != nil {
		return nil, errors.Join(err, Recover(stateDir))
	}
	return &Switch{}, nil
}

// Refresh не нужен: настройка действует сразу на все сети.
func (s *Switch) Refresh() error { return nil }

func (s *Switch) Restore() error { return Recover("") }

// Recover удаляет правило wgsplit, в том числе оставшееся после сбоя.
func Recover(string) error {
	return powershell(fmt.Sprintf(
		"Get-DnsClientNrptRule | Where-Object { $_.Comment -eq '%s' } | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }; Clear-DnsClientCache", ruleComment))
}

// Flush сбрасывает кеш службы DNS-клиента.
func Flush() { _ = powershell("Clear-DnsClientCache") }
