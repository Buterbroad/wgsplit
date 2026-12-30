package country

import (
	"testing"

	"wgsplit/internal/i18n"
)

func TestFind(t *testing.T) {
	for in, want := range map[string]string{
		"fr": "fr", "FR": "fr", "Франция": "fr", "france": "fr", " сша ": "us", "Америка": "us", "UK": "gb", "Англия": "gb",
		"Белоруссия": "by", "рф": "ru", "Кот-д’Ивуар": "ci", "тёркс": "", "Голландия": "nl", "нет такой": "", "": "", "x": "",
	} {
		if c, ok := Find(in); c.Code != want || ok != (want != "") {
			t.Errorf("%q: %q, нужно %q", in, c.Code, want)
		}
	}
}

func TestSearch(t *testing.T) {
	defer i18n.Set("ru")
	for _, l := range []string{"ru", "en"} {
		i18n.Set(l)
		for q, want := range map[string]string{"фра": "fr", "fra": "fr", "de": "de", "герм": "de", "каз": "kz", "зеландия": "nz", "терк": "tc", "states": "us"} {
			if got := Search(q); len(got) == 0 || got[0].Code != want {
				t.Errorf("%s %q: %v", l, q, got)
			}
		}
	}
	if len(Search("")) != len(all) || len(Search("zzz")) != 0 {
		t.Error("пустой или неизвестный запрос")
	}
}

// TestTable: коды и имена однозначны, у каждой страны оба названия.
func TestTable(t *testing.T) {
	if len(all) < 230 {
		t.Fatal(len(all))
	}
	seen := map[string]string{}
	for _, c := range all {
		if len(c.Code) != 2 || c.ru == "" || c.en == "" {
			t.Error(c)
		}
		for _, n := range c.names {
			if was := seen[n]; was != "" && was != c.Code {
				t.Errorf("%q у %s и %s", n, was, c.Code)
			}
			seen[n] = c.Code
		}
	}
}
