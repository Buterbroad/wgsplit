package wgconf

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"wgsplit/internal/i18n"
)

// Поколения AmneziaWG по параметрам, которые в них появились.
const (
	awg10 = iota + 1
	awg15
	awg20
	awg30
	awg31
)

var generations = [...]string{"WireGuard", "AmneziaWG 1.0", "AmneziaWG 1.5", "AmneziaWG 2.0", "AmneziaWG 3.0", "AmneziaWG 3.1"}

// Protocol — название протокола для показа. Версии в самом протоколе нет, она
// определяется по параметрам конфига.
func (c *Config) Protocol() string { return generations[c.awg] }

// Amnezia сообщает, что нужен движок AmneziaWG.
func (c *Config) Amnezia() bool { return c.awg > 0 }

func (c *Config) need(generation int) { c.awg = max(c.awg, generation) }

// В [Interface]: имя в .conf -> имя в UAPI и поколение.
var awgParams = map[string]struct {
	uapi string
	gen  int
}{
	"jc": {"jc", awg10}, "jmin": {"jmin", awg10}, "jmax": {"jmax", awg10},
	"s1": {"s1", awg10}, "s2": {"s2", awg10}, "s3": {"s3", awg20}, "s4": {"s4", awg20},
	"h1": {"h1", awg10}, "h2": {"h2", awg10}, "h3": {"h3", awg10}, "h4": {"h4", awg10},
	"i1": {"i1", awg15}, "i2": {"i2", awg15}, "i3": {"i3", awg15}, "i4": {"i4", awg15}, "i5": {"i5", awg15},
	"headerprotectionkey":    {"header_protection_key", awg30},
	"contentpaddingaddition": {"content_padding_addition", awg30},
	"rekeyaftertime":         {"rekey_after_time", awg30},
	"rekeytimeout":           {"rekey_timeout", awg30},
	"rejectaftertime":        {"reject_after_time", awg30},
	"keepalivetimeout":       {"keepalive_timeout", awg30},
	"maxhandshakeattempts":   {"max_handshake_attempts", awg30},
	"randomtrailers":         {"random_trailers", awg31},
	"disablecookies":         {"disable_cookies", awg31},
}

// setAmnezia разбирает параметр AmneziaWG. Допустимость сочетаний проверяет
// сам движок, см. tunnel.Validate.
func (c *Config) setAmnezia(key, val string) (known bool, err error) {
	p, ok := awgParams[key]
	if !ok {
		return false, nil
	}
	if val == "" { // приложение Amnezia оставляет незаданные параметры пустыми
		return true, nil
	}
	gen := p.gen
	switch key {
	case "headerprotectionkey":
		if val, err = parseKey(val); err != nil {
			return true, err
		}
	case "randomtrailers", "disablecookies":
		switch strings.ToLower(val) {
		case "on", "1", "true":
			val = "true"
		case "off", "0", "false":
			val, gen = "false", awg10
		default:
			return true, i18n.New("ожидалось on или off")
		}
	case "i1", "i2", "i3", "i4", "i5":
	default:
		if val, err = parseRange(val); err != nil {
			return true, err
		}
		if val == "0" {
			gen = awg10
		} else if key[0] == 'h' && strings.Contains(val, "-") {
			gen = awg20
		}
	}
	c.need(gen)
	c.Params = append(c.Params, p.uapi+"="+val)
	return true, nil
}

// parseRange приводит «a», «a-b» и «off» к виду для UAPI.
func parseRange(s string) (string, error) {
	s = strings.ReplaceAll(s, " ", "")
	if strings.EqualFold(strings.Trim(s, "()"), "off") {
		return "0", nil
	}
	lo, hi, isRange := strings.Cut(s, "-")
	a, err := parseInt(lo, 1<<32-1)
	if err != nil {
		return "", err
	}
	if isRange {
		b, err := parseInt(hi, 1<<32-1)
		if err != nil {
			return "", err
		}
		if b < a {
			return "", i18n.Errorf("в диапазоне %s начало больше конца", s)
		}
	}
	return s, nil
}

const maxKey = 1 << 20

// Text возвращает текст .conf из содержимого файла: самого .conf или ключа
// vpn:// приложения Amnezia (файл .vpn). В ключе это Base64 от JSON, сжатого
// функцией qCompress: четыре байта длины и поток zlib.
func Text(b []byte) (string, error) {
	s := strings.TrimSpace(strings.TrimPrefix(string(b), "\ufeff"))
	enc, ok := strings.CutPrefix(s, "vpn://")
	if !ok {
		return string(b), nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.Join(strings.Fields(enc), ""), "="))
	if err != nil {
		return "", i18n.New("ключ vpn:// повреждён или скопирован не целиком")
	}
	if len(raw) > 4 && raw[0] != '{' {
		z, err := zlib.NewReader(bytes.NewReader(raw[4:]))
		if err != nil {
			return "", i18n.New("ключ vpn:// повреждён или скопирован не целиком")
		}
		if raw, err = io.ReadAll(io.LimitReader(z, maxKey)); err != nil {
			return "", i18n.New("ключ vpn:// повреждён или скопирован не целиком")
		}
	}
	return fromAmnezia(raw)
}

func fromAmnezia(b []byte) (string, error) {
	var top struct {
		Default    string                       `json:"defaultContainer"`
		Containers []map[string]json.RawMessage `json:"containers"`
		API        json.RawMessage              `json:"api_config"`
		APIKey     string                       `json:"api_key"`
	}
	if err := json.Unmarshal(b, &top); err != nil {
		return "", i18n.New("в ключе vpn:// нет настроек, которые понимает wgsplit")
	}
	name := func(c map[string]json.RawMessage) string {
		var s string
		_ = json.Unmarshal(c["container"], &s)
		return s
	}
	// Сначала протокол, выбранный в приложении.
	slices.SortStableFunc(top.Containers, func(x, y map[string]json.RawMessage) int {
		rank := func(c map[string]json.RawMessage) int {
			if name(c) == top.Default {
				return 0
			}
			return 1
		}
		return rank(x) - rank(y)
	})
	var others []string
	for _, c := range top.Containers {
		for _, proto := range []string{"awg", "wireguard"} {
			var p struct {
				Last string `json:"last_config"`
			}
			var last struct {
				Config string `json:"config"`
				MTU    any    `json:"mtu"` // строка или число
			}
			if json.Unmarshal(c[proto], &p) != nil || json.Unmarshal([]byte(p.Last), &last) != nil || last.Config == "" {
				continue
			}
			// MTU приложение хранит отдельно от текста конфига.
			if mtu := fmt.Sprint(last.MTU); last.MTU != nil && mtu != "" && !hasMTU(last.Config) {
				last.Config = strings.Replace(last.Config, "[Interface]", "[Interface]\nMTU = "+mtu, 1)
			}
			return last.Config, nil
		}
		others = append(others, strings.TrimPrefix(name(c), "amnezia-"))
	}
	switch {
	case len(top.API) > 0 || top.APIKey != "":
		return "", i18n.New("это ключ подписки Amnezia: адрес сервера и ключи приложение получает само, в файле их нет. Скачайте в Amnezia файл конфигурации AmneziaWG (.conf)")
	case len(others) > 0:
		return "", i18n.Errorf("в ключе нет клиентского конфига WireGuard или AmneziaWG (есть: %s). В Amnezia поделитесь подключением AmneziaWG, а не полным доступом к серверу", strings.Join(others, ", "))
	}
	return "", i18n.New("в ключе vpn:// нет подключений")
}

func hasMTU(conf string) bool {
	return slices.ContainsFunc(strings.Split(conf, "\n"), func(l string) bool {
		k, _, _ := strings.Cut(l, "=")
		return strings.EqualFold(strings.TrimSpace(k), "mtu")
	})
}
