package remote

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wgsplit/internal/gui"
	"wgsplit/internal/paths"
)

const conf = `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA=
Address = 10.0.0.2/32
[Peer]
PublicKey = AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
AllowedIPs = 0.0.0.0/0
Endpoint = 203.0.113.2:51820
`

func TestHelper(t *testing.T) {
	d := t.TempDir()
	p := paths.Paths{Config: d, State: filepath.Join(d, "state"), Log: filepath.Join(d, "log", "l"), Socket: filepath.Join(d, "s", "s")}
	if err := p.Prepare(); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(d, "de.conf")
	if err := os.WriteFile(file, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	var spawned []string
	w := Window{Pick: func() ([]string, error) { return []string{file}, nil }, Spawn: func(a ...string) error { spawned = a; return nil }}
	a, err := New(w, "")
	if err != nil {
		t.Fatal(err)
	}
	gone := make(chan error, 1)
	if err := Connect(a, func(s string) error {
		go func() { gone <- Serve(s, gui.New(p, "")) }()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r, err := a.Import()
	if err != nil || len(r.Added) != 1 || r.Added[0] != "de" {
		t.Fatal(r, err)
	}
	if _, err := a.Call("RemoveService", `["google-gemini"]`); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Call("Use", `["nosuch"]`); err == nil || !strings.Contains(err.Error(), "nosuch") {
		t.Fatal("ошибка помощника потеряна:", err)
	}
	for _, bad := range [][2]string{{"OpenCheckWindow", "[]"}, {"Use", "[]"}, {"Use", "[1]"}} {
		if _, err := a.Call(bad[0], bad[1]); err == nil {
			t.Error("должно отклоняться:", bad)
		}
	}

	if err := a.OpenCheckWindow(); err != nil || len(spawned) != 2 {
		t.Fatal(spawned, err)
	}
	c, err := New(Window{}, spawned[1])
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.Call("State", "[]")
	if err != nil || !strings.Contains(s, `"checker":true`) || !strings.Contains(s, `"de"`) {
		t.Fatal(s, err)
	}
	if _, err := c.Call("Stop", "[]"); err == nil {
		t.Error("окно проверки не должно ничего менять")
	}

	a.Close()
	select {
	case <-Lost(c):
	case <-time.After(5 * time.Second):
		t.Error("окно проверки не узнало о закрытии главного")
	}
	if err := <-gone; err != nil {
		t.Error("помощник:", err)
	}
	if _, err := os.Stat(a.dir); !errors.Is(err, os.ErrNotExist) {
		t.Error("каталог с сокетами остался")
	}
	if _, err := a.Call("State", "[]"); err == nil {
		t.Error("вызов после закрытия")
	}
}

func TestDenied(t *testing.T) {
	a, err := New(Window{}, "")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := Connect(a, func(string) error { return ErrDenied }); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if _, err := a.Call("State", "[]"); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
}
