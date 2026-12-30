package engine

import "testing"

func TestPrefixList(t *testing.T) {
	p, err := parsePrefixList([]byte(`{"creationTime":"2026","prefixes":[{"ipv4Prefix":"13.68.255.10/32"},{"ipv6Prefix":"2606:4700::/48"},{"x":"0.0.0.0/0"},{"x":"10.0.0.0/24"}]}`))
	if err != nil || len(p) != 2 {
		t.Fatal(p, err)
	}
	if p, err = parsePrefixList([]byte("# c\n1.2.3.4\n5.6.7.0/24 # x\n")); err != nil || len(p) != 2 {
		t.Fatal(p, err)
	}
	if _, err = parsePrefixList([]byte("<html>")); err == nil {
		t.Fatal("принят HTML")
	}
}
