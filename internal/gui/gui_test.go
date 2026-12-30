package gui

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"wgsplit/internal/paths"
)

func TestVerdict(t *testing.T) {
	in, out, bad := Route{IP: "a", Tunnel: true, Want: true, Millis: 5}, Route{IP: "b", Millis: 5}, Route{IP: "c", Error: "x"}
	leak, extra := Route{IP: "d", Want: true, Millis: 5}, Route{IP: "e", Tunnel: true, Millis: 5}
	for _, c := range []struct {
		routes  []Route
		running bool
		want    string
	}{
		{[]Route{in}, true, "ok"},
		{[]Route{in, leak}, true, "leak"},
		{[]Route{in, bad}, true, "ok"},
		{[]Route{in, out}, true, "ok"}, // путь выбирает адрес
		{[]Route{bad}, true, "fail"},
		{[]Route{out}, true, "ok"},
		{[]Route{extra}, true, "shared"},
		{[]Route{leak}, false, "off"},
	} {
		if got, _ := verdict(&Result{Routes: c.routes}, c.running, false); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
}

func TestNamesAndLog(t *testing.T) {
	d := t.TempDir()
	a := New(paths.Paths{Config: d, State: d, Log: filepath.Join(d, "log")}, "")
	if err := os.Mkdir(filepath.Join(d, "profiles"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "profiles", "wg0.conf"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{"/x/wg0.conf": "wg0-2", "/x/Мой сервер.conf": "wg", "/x/de vpn (1).conf": "de-vpn-1"} {
		if got := a.profileName(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	line := "time=" + time.Now().Format(time.RFC3339Nano) + ` level=ERROR msg="завершение с ошибкой" err="DNS-порт: \"53\" занят"` + "\n"
	if err := os.WriteFile(a.p.Log, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := a.lastError(time.Now().Add(-time.Minute)); got != `DNS-порт: "53" занят` {
		t.Error(got)
	}
	if got := a.lastError(time.Now().Add(time.Minute)); got != "" {
		t.Error(got)
	}
}
