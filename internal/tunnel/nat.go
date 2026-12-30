package tunnel

import (
	"encoding/binary"
	"net/netip"
)

// alias — подмена адреса туннеля. Серверы часто выдают всем клиентам один и тот
// же 10.8.0.2, а ОС не назначает одинаковый адрес двум интерфейсам. Поэтому
// интерфейс получает свой адрес local, а сервер по-прежнему видит conf.
type alias struct{ local, conf netip.Addr }

func (t *tracked) outgoing(pkt []byte) {
	for _, a := range t.nat {
		swap(pkt, a.local, a.conf, false)
	}
}

func (t *tracked) incoming(pkt []byte) {
	for _, a := range t.nat {
		swap(pkt, a.conf, a.local, true)
	}
}

// fix поправляет контрольную сумму после замены байтов (RFC 1624).
func fix(sum, old, new []byte) {
	s := uint32(^binary.BigEndian.Uint16(sum))
	for i := 0; i < len(old); i += 2 {
		s += uint32(^binary.BigEndian.Uint16(old[i:])) + uint32(binary.BigEndian.Uint16(new[i:]))
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	binary.BigEndian.PutUint16(sum, ^uint16(s))
}

// swap меняет адрес отправителя (dst=false) или получателя вместе с
// контрольными суммами. В сообщениях ICMP об ошибке меняется и адрес внутри
// вложенного пакета, иначе ОС не узнает, к какому соединению оно относится.
func swap(pkt []byte, from, to netip.Addr, dst bool) {
	if a, ok := addrOf(pkt, dst); !ok || a != from {
		return
	}
	old, now := from.AsSlice(), to.AsSlice()
	proto, l4, first := payload(pkt)
	if from.Is4() {
		at := 12
		if dst {
			at = 16
		}
		copy(pkt[at:], now)
		fix(pkt[10:12], old, now)
	} else {
		at := 8
		if dst {
			at = 24
		}
		copy(pkt[at:], now)
	}
	if !first || l4 > len(pkt) {
		return // у продолжения фрагмента нет заголовка TCP или UDP
	}
	b := pkt[l4:]
	switch {
	case proto == 6 && len(b) >= 18:
		fix(b[16:18], old, now)
	case proto == 17 && len(b) >= 8 && (b[6] != 0 || b[7] != 0):
		fix(b[6:8], old, now)
		if b[6] == 0 && b[7] == 0 {
			b[6], b[7] = 0xff, 0xff // ноль означал бы «суммы нет»
		}
	case proto == 1 && len(b) >= 8 && (b[0] == 3 || b[0] == 11 || b[0] == 12):
		// Замена адреса и суммы вложенного заголовка взаимно гасятся,
		// поэтому сумма самого ICMP не меняется.
		if in := b[8:]; len(in) >= 20 {
			if a, ok := addrOf(in, !dst); ok && a == from {
				at := 16
				if dst {
					at = 12
				}
				copy(in[at:], now)
				fix(in[10:12], old, now)
			}
		}
	case proto == 58 && len(b) >= 8:
		fix(b[2:4], old, now)
		if in := b[8:]; b[0] < 128 && len(in) >= 40 {
			if a, ok := addrOf(in, !dst); ok && a == from {
				at := 24
				if dst {
					at = 8
				}
				copy(in[at:], now)
				fix(b[2:4], old, now)
			}
		}
	}
}

// payload находит протокол и начало данных за заголовками IP. first: это целый
// пакет или первый фрагмент.
func payload(pkt []byte) (proto byte, at int, first bool) {
	if pkt[0]>>4 == 4 {
		return pkt[9], int(pkt[0]&15) * 4, binary.BigEndian.Uint16(pkt[6:])&0x1fff == 0
	}
	proto, at = pkt[6], 40
	for len(pkt) >= at+8 {
		switch proto {
		case 0, 43, 60:
			proto, at = pkt[at], at+8+int(pkt[at+1])*8
		case 44:
			if binary.BigEndian.Uint16(pkt[at+2:])>>3 != 0 {
				return proto, at, false
			}
			proto, at = pkt[at], at+8
		default:
			return proto, at, true
		}
	}
	return proto, at, false
}
