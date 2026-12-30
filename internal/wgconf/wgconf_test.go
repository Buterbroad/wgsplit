package wgconf

import (
	"strings"
	"testing"
)

const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE="

func TestParse(t *testing.T) {
	c, err := Parse("\ufeff[Interface]\r\nPrivateKey = " + key + "\r\nAddress = 10.0.0.2/24, fd00::2/64 # c\r\nDNS = 1.1.1.1\nPostUp = rm -rf /\n" +
		"[Peer]\nPublicKey=" + key + "\nAllowedIPs = 10.0.0.0/24\n" +
		"[Peer]\nPublicKey=" + strings.Replace(key, "AAE=", "AAI=", 1) + "\nEndpoint = [2001:db8::1]:51820\nAllowedIPs = 0.0.0.0/0,::/0\nPersistentKeepalive = 25\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Addresses) != 2 || len(c.Warnings) != 2 || c.ExitPeer() != 1 || c.Peers[1].Keepalive != "25" || !c.Peers[1].CoversAll(true) {
		t.Fatalf("%+v", c)
	}
}

func TestErrors(t *testing.T) {
	base := "[Interface]\nPrivateKey=" + key + "\nAddress=10.0.0.2\n"
	for name, text := range map[string]string{
		"нет пира": base, "ключ": "[Interface]\nPrivateKey=SECRETVALUE\n",
		"нет endpoint": base + "[Peer]\nPublicKey=" + key + "\n",
	} {
		_, err := Parse(text)
		if err == nil {
			t.Errorf("%s: ошибка не найдена", name)
		} else if strings.Contains(err.Error(), "SECRETVALUE") {
			t.Errorf("ключ попал в ошибку: %v", err)
		}
	}
}
