package wgconf

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

const peer = "[Peer]\nPublicKey=" + key + "\nEndpoint=203.0.113.2:51820\nAllowedIPs=0.0.0.0/0\n"

func TestGenerations(t *testing.T) {
	base := "[Interface]\nPrivateKey=" + key + "\nAddress=10.0.0.2\n"
	v1 := "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 20\nS2 = 30\nH1 = 11\nH2 = 12\nH3 = 13\nH4 = 14\n"
	for _, c := range []struct{ text, peer, want string }{
		{"", "", "WireGuard"},
		{"Jc =\nI2 = \nHeaderProtectionKey = \n", "", "WireGuard"},
		{v1, "AdvancedSecurity = on\n", "AmneziaWG 1.0"},
		{v1 + "S3 = 0\nS4 = 0\nRandomTrailers = off\n", "", "AmneziaWG 1.0"},
		{v1 + "I1 = <b 0x0a0b><r 16><t>\nI2 =\n", "", "AmneziaWG 1.5"},
		{v1 + "S3 = 15\nS4 = 16\n", "", "AmneziaWG 2.0"},
		{"H1 = 100-200\n", "", "AmneziaWG 2.0"},
		{v1 + "HeaderProtectionKey = " + key + "\nContentPaddingAddition = 10 - 100\n", "", "AmneziaWG 3.0"},
		{"", "PersistentKeepalive = 20-30\n", "AmneziaWG 3.0"},
		{v1 + "RandomTrailers = on\nDisableCookies = off\n", "", "AmneziaWG 3.1"},
	} {
		got, err := Parse(base + c.text + peer + c.peer)
		if err != nil {
			t.Errorf("%s: %v", c.want, err)
			continue
		}
		if got.Protocol() != c.want {
			t.Errorf("%q: %s, ожидалось %s", c.text, got.Protocol(), c.want)
		}
		if want := map[bool]int{true: 1280, false: 1420}[got.Amnezia()]; got.MTU != want {
			t.Errorf("%s: MTU %d", c.want, got.MTU)
		}
	}
	for _, bad := range []string{"Jc = x\n", "H1 = 9-5\n", "S1 = -1\n", "RandomTrailers = maybe\n", "HeaderProtectionKey = SECRETVALUE\n", "Jx = 1\n"} {
		if _, err := Parse(base + bad + peer); err == nil {
			t.Errorf("ошибка не найдена: %q", bad)
		} else if strings.Contains(err.Error(), "SECRETVALUE") {
			t.Errorf("ключ попал в ошибку: %v", err)
		}
	}
	if _, err := Parse(base + "MTU = 1200\n" + peer); err != nil {
		t.Error(err)
	}
	if _, err := Parse(base + "MTU = 1200\nAddress = fd00::2\n" + peer); err == nil {
		t.Error("MTU 1200 с IPv6 должен отклоняться")
	}
}

func vpnKey(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var z bytes.Buffer
	z.Write([]byte{0, 0, byte(len(b) >> 8), byte(len(b))})
	w := zlib.NewWriter(&z)
	_, _ = w.Write(b)
	_ = w.Close()
	return []byte("vpn://" + base64.RawURLEncoding.EncodeToString(z.Bytes()) + "\n")
}

func TestVPNKey(t *testing.T) {
	type m = map[string]any
	last := func(conf string) string {
		b, _ := json.Marshal(m{"config": conf, "mtu": "1300"})
		return string(b)
	}
	conf := "[Interface]\nPrivateKey=" + key + "\nAddress=10.0.0.2\nJc=4\n" + peer
	two := vpnKey(t, m{"defaultContainer": "amnezia-awg2", "containers": []m{
		{"container": "amnezia-openvpn", "openvpn": m{"last_config": "{}"}},
		{"container": "amnezia-wireguard", "wireguard": m{"last_config": last("wrong")}},
		{"container": "amnezia-awg2", "awg": m{"last_config": last(conf)}},
	}})
	s, err := Text(two)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(s)
	if err != nil || c.MTU != 1300 || c.Protocol() != "AmneziaWG 1.0" {
		t.Fatal(c, err)
	}
	if s, err := Text([]byte(conf)); err != nil || s != conf {
		t.Error("обычный .conf не должен меняться:", err)
	}
	for want, b := range map[string][]byte{
		"подписки":  vpnKey(t, m{"config_version": 2, "api_config": m{"x": 1}}),
		"xray":      vpnKey(t, m{"containers": []m{{"container": "amnezia-xray", "xray": m{}}}}),
		"повреждён": two[:40],
	} {
		if _, err := Text(b); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
}
