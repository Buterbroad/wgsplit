package tunnel

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func sum(b ...[]byte) uint16 {
	var s uint32
	all := bytes.Join(b, nil)
	if len(all)%2 == 1 {
		all = append(all, 0)
	}
	for i := 0; i < len(all); i += 2 {
		s += uint32(binary.BigEndian.Uint16(all[i:]))
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return ^uint16(s)
}

// packet собирает пакет с верными контрольными суммами.
func packet(src, dst netip.Addr, proto byte, at int, l4 []byte) []byte {
	l4 = bytes.Clone(l4)
	pseudo := append(append(src.AsSlice(), dst.AsSlice()...), 0, 0, byte(len(l4)>>8), byte(len(l4)), 0, proto)
	if proto == 1 {
		pseudo = nil
	}
	binary.BigEndian.PutUint16(l4[at:], 0)
	binary.BigEndian.PutUint16(l4[at:], sum(pseudo, l4))
	if src.Is4() {
		h := make([]byte, 20)
		h[0], h[8], h[9] = 0x45, 64, proto
		binary.BigEndian.PutUint16(h[2:], uint16(20+len(l4)))
		copy(h[12:], src.AsSlice())
		copy(h[16:], dst.AsSlice())
		binary.BigEndian.PutUint16(h[10:], sum(h))
		return append(h, l4...)
	}
	h := make([]byte, 40)
	h[0], h[6], h[7] = 0x60, proto, 64
	binary.BigEndian.PutUint16(h[4:], uint16(len(l4)))
	copy(h[8:], src.AsSlice())
	copy(h[24:], dst.AsSlice())
	return append(h, l4...)
}

func TestAlias(t *testing.T) {
	data := bytes.Repeat([]byte{0xa7, 3, 0x51}, 21)
	for _, x := range [][3]string{{"198.19.51.1", "10.8.0.2", "1.1.1.1"}, {"fd57:6773:706c::1", "fd08::2", "2606:4700::1111"}} {
		local, conf, far := netip.MustParseAddr(x[0]), netip.MustParseAddr(x[1]), netip.MustParseAddr(x[2])
		tr := &tracked{nat: []alias{{local, conf}}}
		icmp := byte(1)
		if local.Is6() {
			icmp = 58
		}
		for _, c := range []struct {
			proto byte
			at    int
		}{{6, 16}, {17, 6}, {icmp, 2}} {
			d := bytes.Clone(data)
			d[0] = 200 // ICMP: не сообщение об ошибке
			p := packet(local, far, c.proto, c.at, d)
			tr.outgoing(p)
			if !bytes.Equal(p, packet(conf, far, c.proto, c.at, d)) {
				t.Errorf("исходящий: %v, протокол %d", local, c.proto)
			}
			p = packet(far, conf, c.proto, c.at, d)
			tr.incoming(p)
			if !bytes.Equal(p, packet(far, local, c.proto, c.at, d)) {
				t.Errorf("входящий: %v, протокол %d", local, c.proto)
			}
		}
		// Ошибка «пакет слишком велик»: внутри заголовок нашего же пакета.
		wrap := func(own netip.Addr) []byte {
			kind := byte(3)
			if own.Is6() {
				kind = 2
			}
			return append([]byte{kind, 4, 0, 0, 0, 0, 5, 0}, packet(own, far, 99, 16, data)...)
		}
		p := packet(far, conf, icmp, 2, wrap(conf))
		tr.incoming(p)
		want := packet(far, local, icmp, 2, wrap(local))
		// Сумма вложенного пакета не проверяется и остаётся прежней.
		if n := len(p) - len(data); !bytes.Equal(p[:20], want[:20]) || !bytes.Equal(p[n-20:n], want[n-20:n]) {
			t.Errorf("вложенный заголовок не исправлен: %v", local)
		}
		if a, _ := addrOf(p, true); a != local {
			t.Error(a)
		}
		l4 := p[len(p)-len(wrap(conf)):]
		pseudo := append(append(far.AsSlice(), local.AsSlice()...), 0, 0, byte(len(l4)>>8), byte(len(l4)), 0, icmp)
		if local.Is4() {
			pseudo = nil
		}
		if sum(pseudo, l4) != 0 {
			t.Errorf("сумма ICMP неверна: %v", local)
		}
		other := packet(far, far, 6, 16, data)
		p = bytes.Clone(other)
		tr.incoming(p)
		tr.outgoing(p)
		if !bytes.Equal(p, other) {
			t.Error("изменён чужой пакет")
		}
	}
}
