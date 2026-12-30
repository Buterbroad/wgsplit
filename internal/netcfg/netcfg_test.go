package netcfg

import (
	"net/netip"
	"testing"

	"wgsplit/internal/routes"
)

func TestRouteInterface(t *testing.T) {
	out := "   route to: 104.18.32.47\ndestination: 104.18.32.47\n  interface: utun5\n      flags: <UP,HOST,DONE,STATIC>\n"
	if got := routeInterface(out); got != "utun5" {
		t.Error(got)
	}
	if got := routeInterface("route: writing to routing socket: not in table\n"); got != "" {
		t.Error(got)
	}
}

func TestDefaultGateway(t *testing.T) {
	v4 := `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
0/1                utun5              USc                 utun5
default            192.168.1.1        UGScg                 en0
default            192.168.1.1        UGScIg                en1
127                127.0.0.1          UCS                   lo0
`
	v6 := `Internet6:
Destination                             Gateway                                 Flags               Netif Expire
default                                 fe80::%utun0                            UGcIg               utun0
default                                 fe80::1%en0                             UGcg                  en0
`
	if g := defaultGateway(v4, "utun5"); g != (routes.Gateway{Via: netip.MustParseAddr("192.168.1.1"), Link: "en0"}) {
		t.Error(g)
	}
	if g := defaultGateway(v6, "utun5"); g != (routes.Gateway{Via: netip.MustParseAddr("fe80::1%en0"), Link: "en0"}) {
		t.Error(g)
	}
	if g := defaultGateway("default link#20 UCS ppp0\n", "utun5"); g != (routes.Gateway{Link: "ppp0"}) {
		t.Error(g)
	}
	if g := defaultGateway("Internet:\n", "utun5"); g.Valid() {
		t.Error(g)
	}
	if g := routeGateway("   route to: 1.2.3.4\ndestination: 1.2.3.4\n    gateway: 192.168.1.1\n  interface: en0\n"); g != "192.168.1.1" {
		t.Error(g)
	}
}
