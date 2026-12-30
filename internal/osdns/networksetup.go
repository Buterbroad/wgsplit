package osdns

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"

	"wgsplit/internal/config"
	"wgsplit/internal/i18n"
)

// serviceDNS переключает DNS сетевых служб macOS через networksetup. Прежние
// серверы хранятся в файле, чтобы вернуть их и после сбоя. Логика не зависит
// от ОС, поэтому проверяется тестами на любой платформе.
type serviceDNS struct {
	run    func(args ...string) (string, error)
	server string
	state  string

	mu   sync.Mutex
	done bool
}

type serviceBackup struct {
	Server   string              `json:"server"`
	Services map[string][]string `json:"services"` // пусто: DNS выдаёт DHCP
}

// services возвращает имена сетевых служб; «*» отмечает выключенные.
func (s *serviceDNS) services() ([]string, error) {
	out, err := s.run("-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	var list []string
	for i, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if l = strings.TrimPrefix(strings.TrimSpace(l), "*"); i > 0 && l != "" {
			list = append(list, l)
		}
	}
	if len(list) == 0 {
		return nil, i18n.New("networksetup не показал ни одной сетевой службы")
	}
	return list, nil
}

func (s *serviceDNS) get(service string) ([]string, error) {
	out, err := s.run("-getdnsservers", service)
	if err != nil {
		return nil, err
	}
	servers := []string{}
	for _, f := range strings.Fields(out) { // вместо пустого списка печатается фраза
		if _, err := netip.ParseAddr(f); err == nil {
			servers = append(servers, f)
		}
	}
	return servers, nil
}

func (s *serviceDNS) set(service string, servers []string) error {
	if len(servers) == 0 {
		servers = []string{"Empty"}
	}
	if _, err := s.run(append([]string{"-setdnsservers", service}, servers...)...); err != nil {
		return i18n.Errorf("DNS службы %q: %w", service, err)
	}
	return nil
}

func (s *serviceDNS) load() (*serviceBackup, error) {
	b := &serviceBackup{Server: s.server, Services: map[string][]string{}}
	j, err := os.ReadFile(s.state)
	if errors.Is(err, os.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return nil, err
	}
	return b, json.Unmarshal(j, b)
}

// apply направляет все службы на прокси. Повторный вызов подхватывает новые
// службы и чужие правки: они становятся значением, которое вернётся потом.
func (s *serviceDNS) apply() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return nil
	}
	list, err := s.services()
	if err != nil {
		return err
	}
	b, err := s.load()
	if err != nil {
		return err
	}
	var change []string
	for _, name := range list {
		cur, err := s.get(name)
		if err != nil {
			return err
		}
		if slices.Equal(cur, []string{s.server}) {
			continue
		}
		b.Services[name] = cur
		change = append(change, name)
	}
	if len(change) == 0 {
		return nil
	}
	j, err := json.Marshal(b)
	if err != nil {
		return err
	}
	if err := config.WriteAtomic(s.state, j, 0o600); err != nil {
		return err
	}
	for _, name := range change {
		if err := s.set(name, []string{s.server}); err != nil {
			return err
		}
	}
	return nil
}

// restore возвращает прежние серверы там, где всё ещё указан прокси.
func (s *serviceDNS) restore() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.done = true
	if _, err := os.Stat(s.state); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	b, err := s.load()
	if err != nil {
		return err
	}
	list, err := s.services()
	if err != nil {
		return err
	}
	var errs []error
	for name, old := range b.Services {
		if !slices.Contains(list, name) {
			continue // службу успели удалить
		}
		cur, err := s.get(name)
		if err == nil && slices.Equal(cur, []string{b.Server}) {
			err = s.set(name, old)
		}
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	return os.Remove(s.state)
}
