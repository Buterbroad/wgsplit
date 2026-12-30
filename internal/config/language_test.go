package config

import (
	"reflect"
	"strings"
	"testing"

	"wgsplit/internal/i18n"
)

// TestLocalize: в любом языке rules.yaml содержит те же правила, а пример зон
// остаётся рабочим после снятия комментария.
func TestLocalize(t *testing.T) {
	defer i18n.Set("ru")
	want, err := Parse(defaultRules)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range i18n.Languages() {
		i18n.Set(l.Code)
		text := string(localize(defaultRules))
		got, err := Parse([]byte(text))
		if err != nil {
			t.Fatalf("%s: %v", l.Code, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: правила изменились", l.Code)
		}
		if l.Code != "ru" && strings.Contains(text, "Правила wgsplit. После ручной") {
			t.Errorf("%s: комментарии не переведены", l.Code)
		}
		text = strings.Replace(text, "  forward_zones: {}\n", "", 1)
		for _, key := range []string{"forward_zones:", "  corp.", "  lan:"} {
			i := strings.Index(text, "# "+key)
			if i < 0 {
				t.Fatalf("%s: нет строки %q", l.Code, key)
			}
			text = text[:i] + text[i+2:]
		}
		if r, err := Parse([]byte(text)); err != nil || len(r.DNS.ForwardZones) != 2 {
			t.Errorf("%s: пример зон: %v", l.Code, err)
		}
	}
}
