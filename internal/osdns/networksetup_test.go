package osdns

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakeSetup имитирует networksetup.
type fakeSetup struct {
	dns  map[string][]string
	fail string
}

func (f *fakeSetup) run(a ...string) (string, error) {
	switch a[0] {
	case "-listallnetworkservices":
		out := "An asterisk (*) denotes that a network service is disabled.\n"
		for n := range f.dns {
			if n == "Thunderbolt Bridge" {
				out += "*"
			}
			out += n + "\n"
		}
		return out, nil
	case "-getdnsservers":
		if d := f.dns[a[1]]; len(d) > 0 {
			return strings.Join(d, "\n") + "\n", nil
		}
		return "There aren't any DNS Servers set on " + a[1] + ".\n", nil
	case "-setdnsservers":
		if a[1] == f.fail {
			return "", errors.New("отказ")
		}
		f.dns[a[1]] = a[2:]
		if a[2] == "Empty" {
			f.dns[a[1]] = nil
		}
		return "", nil
	}
	return "", errors.New("неизвестная команда")
}

func TestServiceDNS(t *testing.T) {
	f := &fakeSetup{dns: map[string][]string{"Wi-Fi": nil, "USB 10/100/1000 LAN": {"192.168.1.1", "fd00::1"}, "Thunderbolt Bridge": nil}}
	state := filepath.Join(t.TempDir(), "dns.json")
	mk := func() *serviceDNS { return &serviceDNS{run: f.run, server: "127.0.0.1", state: state} }
	check := func(want map[string]string) {
		t.Helper()
		for n, w := range want {
			if got := strings.Join(f.dns[n], " "); got != w {
				t.Errorf("%s: %q, нужно %q", n, got, w)
			}
		}
	}
	s := mk()
	if err := s.apply(); err != nil {
		t.Fatal(err)
	}
	check(map[string]string{"Wi-Fi": "127.0.0.1", "USB 10/100/1000 LAN": "127.0.0.1", "Thunderbolt Bridge": "127.0.0.1"})
	// Подключили новый адаптер, а в Wi-Fi пользователь вписал свой DNS.
	f.dns["iPhone USB"] = nil
	f.dns["Wi-Fi"] = []string{"8.8.8.8"}
	if err := s.apply(); err != nil {
		t.Fatal(err)
	}
	check(map[string]string{"Wi-Fi": "127.0.0.1", "iPhone USB": "127.0.0.1"})

	// Сбой: восстанавливает уже другой процесс. Одна служба удалена.
	delete(f.dns, "Thunderbolt Bridge")
	f.fail = "Wi-Fi"
	if err := mk().restore(); err == nil {
		t.Fatal("ошибка потеряна")
	}
	if _, err := os.Stat(state); err != nil {
		t.Fatal("при неудаче копия должна остаться", err)
	}
	f.fail = ""
	if err := mk().restore(); err != nil {
		t.Fatal(err)
	}
	check(map[string]string{"Wi-Fi": "8.8.8.8", "USB 10/100/1000 LAN": "192.168.1.1 fd00::1", "iPhone USB": ""})
	if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("копия не удалена", err)
	}

	// После остановки фоновое обновление не должно вернуть прокси.
	if err := s.restore(); err != nil {
		t.Fatal(err)
	}
	if err := s.apply(); err != nil || !slices.Equal(f.dns["Wi-Fi"], []string{"8.8.8.8"}) {
		t.Fatal(err, f.dns)
	}
}
