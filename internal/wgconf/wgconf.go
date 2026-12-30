// Package wgconf разбирает .conf-файлы WireGuard и AmneziaWG.
package wgconf

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"wgsplit/internal/i18n"
)

type Peer struct {
	PublicKey    string // hex
	PresharedKey string // hex, может быть пустым
	Endpoint     string // host:port
	AllowedIPs   []netip.Prefix
	Keepalive    string // секунды; у AmneziaWG может быть диапазон
}

type Config struct {
	PrivateKey string // hex
	Addresses  []netip.Addr
	FwMark     uint32
	MTU        int
	Peers      []Peer
	Params     []string // параметры AmneziaWG в виде строк UAPI
	Warnings   []string

	awg int
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(string(b))
}

func parseKey(s string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return "", i18n.New("ключ должен быть 32 байтами в base64")
	}
	return hex.EncodeToString(b), nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parsePrefix(s string) (netip.Prefix, error) {
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	return netip.ParsePrefix(s)
}

func parseInt(s string, max int) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > max {
		return 0, i18n.Errorf("число от 0 до %d, получено %q", max, s)
	}
	return n, nil
}

// Parse не включает содержимое строк с ключами в текст ошибок.
func Parse(text string) (*Config, error) {
	c := &Config{}
	section := ""
	sc := bufio.NewScanner(strings.NewReader(strings.TrimPrefix(text, "\ufeff")))
	for n := 1; sc.Scan(); n++ {
		line, _, _ := strings.Cut(sc.Text(), "#")
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			switch strings.ToLower(line) {
			case "[interface]":
				section = "interface"
			case "[peer]":
				section = "peer"
				c.Peers = append(c.Peers, Peer{})
			default:
				return nil, i18n.Errorf("строка %d: неизвестная секция %s", n, line)
			}
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, i18n.Errorf("строка %d: ожидалось «ключ = значение»", n)
		}
		key, val = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(val)
		var err error
		switch section {
		case "interface":
			err = c.setInterface(key, val)
		case "peer":
			err = c.setPeer(&c.Peers[len(c.Peers)-1], key, val)
		default:
			err = i18n.New("параметр вне секции")
		}
		if err != nil {
			return nil, i18n.Errorf("строка %d (%s): %w", n, key, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return c, c.validate()
}

func (c *Config) setInterface(key, val string) (err error) {
	switch key {
	case "privatekey":
		c.PrivateKey, err = parseKey(val)
	case "address":
		for _, s := range splitList(val) {
			p, err := parsePrefix(s)
			if err != nil {
				return err
			}
			c.Addresses = append(c.Addresses, p.Addr().Unmap())
		}
	case "listenport":
		_, err = parseInt(val, 65535) // проверяется, но не используется
	case "mtu":
		c.MTU, err = parseInt(val, 65535)
		if err == nil && c.MTU < 576 {
			err = i18n.New("MTU должен быть не меньше 576")
		}
	case "fwmark":
		if strings.EqualFold(val, "off") {
			return nil
		}
		var v uint64
		v, err = strconv.ParseUint(val, 0, 32)
		c.FwMark = uint32(v)
	case "dns", "table", "preup", "postup", "predown", "postdown", "saveconfig":
		c.Warnings = append(c.Warnings, i18n.Sprintf("параметр %s игнорируется: DNS и маршрутами управляет wgsplit, команды из конфига не выполняются", key))
	default:
		known, err := c.setAmnezia(key, val)
		if !known {
			return i18n.New("неизвестный параметр")
		}
		return err
	}
	return err
}

func (c *Config) setPeer(p *Peer, key, val string) (err error) {
	switch key {
	case "publickey":
		p.PublicKey, err = parseKey(val)
	case "presharedkey":
		p.PresharedKey, err = parseKey(val)
	case "endpoint":
		host, port, e := net.SplitHostPort(val)
		if e != nil || host == "" {
			return i18n.New("ожидалось host:port")
		}
		if n, e := parseInt(port, 65535); e != nil || n == 0 {
			return i18n.New("неверный порт")
		}
		p.Endpoint = val
	case "allowedips":
		for _, s := range splitList(val) {
			pr, err := parsePrefix(s)
			if err != nil {
				return err
			}
			p.AllowedIPs = append(p.AllowedIPs, pr.Masked())
		}
	case "persistentkeepalive":
		if val == "" {
			return nil
		}
		if p.Keepalive, err = parseRange(val); strings.Contains(p.Keepalive, "-") {
			c.need(awg30)
		}
	case "advancedsecurity": // признак AmneziaWG для модуля ядра, здесь не нужен
	default:
		return i18n.New("неизвестный параметр")
	}
	return err
}

func (c *Config) validate() error {
	switch {
	case c.PrivateKey == "":
		return i18n.New("нет PrivateKey")
	case len(c.Addresses) == 0:
		return i18n.New("нет Address в [Interface]")
	case len(c.Peers) == 0:
		return i18n.New("нет секции [Peer]")
	}
	switch {
	case c.MTU == 0 && c.Amnezia():
		c.MTU = 1280 // запас на добавки к пакетам, значение приложения Amnezia
	case c.MTU == 0:
		c.MTU = 1420
	case c.MTU < 1280 && slices.ContainsFunc(c.Addresses, netip.Addr.Is6):
		return i18n.New("с IPv6-адресом MTU должен быть не меньше 1280")
	}
	seen := map[string]bool{}
	for i, p := range c.Peers {
		if p.PublicKey == "" {
			return i18n.Errorf("peer %d: нет PublicKey", i+1)
		}
		if seen[p.PublicKey] {
			return i18n.Errorf("peer %d: PublicKey повторяется", i+1)
		}
		seen[p.PublicKey] = true
	}
	if c.Peers[c.ExitPeer()].Endpoint == "" {
		return i18n.New("у пира, через который пойдёт трафик, нет Endpoint")
	}
	return nil
}

// ExitPeer — пир для целевого трафика: первый с маршрутом по умолчанию, иначе первый.
func (c *Config) ExitPeer() int {
	for i, p := range c.Peers {
		if p.CoversAll(false) || p.CoversAll(true) {
			return i
		}
	}
	return 0
}

// CoversAll сообщает, есть ли в AllowedIPs 0.0.0.0/0 (или ::/0 для v6).
func (p *Peer) CoversAll(v6 bool) bool {
	for _, a := range p.AllowedIPs {
		if a.Bits() == 0 && a.Addr().Is6() == v6 {
			return true
		}
	}
	return false
}
