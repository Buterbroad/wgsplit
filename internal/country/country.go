// Package country — справочник стран: названия, национальные зоны и сайты для
// проверки. Сами адреса стран лежат в пакете base.
package country

import (
	"cmp"
	_ "embed"
	"slices"
	"strings"

	"wgsplit/internal/i18n"
)

//go:embed countries.tsv
var table string

type Country struct {
	Code  string
	Zones []string // национальные зоны в punycode; пусто, если зону продают всем
	Site  string   // сайт для проверки, есть не у всех
	ru    string
	en    string
	names []string // названия и привычные имена в виде для сравнения
}

// Name — название на текущем языке.
func (c Country) Name() string {
	if i18n.Current() == "ru" {
		return c.ru
	}
	return c.en
}

var (
	all    []Country
	byCode = map[string]int{}
)

func split(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' })
}

// yo и ye — «ё» и «е»: кириллица в кавычках считалась бы надписью для перевода.
const yo, ye = string(rune(0x451)), string(rune(0x435))

// norm сводит написания к одному: регистр, «ё», тире и апострофы не важны.
func norm(s string) string {
	s = strings.NewReplacer(yo, ye, "-", " ", "—", " ", "'", "", "’", "", ".", "").Replace(strings.ToLower(s))
	return strings.Join(strings.Fields(s), " ")
}

func init() {
	for l := range strings.Lines(table) {
		f := strings.Split(strings.TrimRight(l, "\r\n"), "\t")
		if len(f) != 6 {
			continue // заголовок
		}
		c := Country{Code: f[0], ru: f[1], en: f[2], Zones: split(f[4]), Site: f[5]}
		for _, n := range append([]string{f[1], f[2]}, split(f[3])...) {
			c.names = append(c.names, norm(n))
		}
		byCode[c.Code] = len(all)
		all = append(all, c)
	}
}

// Codes — коды всех стран.
func Codes() []string {
	out := make([]string, len(all))
	for i, c := range all {
		out[i] = c.Code
	}
	return out
}

// Get находит страну по коду.
func Get(code string) (Country, bool) {
	i, ok := byCode[code]
	if !ok {
		return Country{}, false
	}
	return all[i], true
}

// Find узнаёт страну по коду или полному названию на любом языке.
func Find(s string) (Country, bool) {
	if c, ok := Get(strings.ToLower(strings.TrimSpace(s))); ok {
		return c, true
	}
	q := norm(s)
	for _, c := range all {
		if q != "" && slices.Contains(c.names, q) {
			return c, true
		}
	}
	return Country{}, false
}

// Search ищет по коду и части названия; пустой запрос даёт все страны.
func Search(s string) []Country {
	q := norm(s)
	type hit struct {
		Country
		rank int
	}
	var hits []hit
	for _, c := range all {
		rank := 9
		if q == "" || q == c.Code || slices.Contains(c.names, q) {
			rank = 0
		}
		for _, n := range c.names {
			switch {
			case strings.HasPrefix(n, q):
				rank = min(rank, 1)
			case strings.Contains(n, " "+q):
				rank = min(rank, 2)
			case len([]rune(q)) > 2 && strings.Contains(n, q):
				rank = min(rank, 3)
			}
		}
		if rank < 9 {
			hits = append(hits, hit{c, rank})
		}
	}
	slices.SortFunc(hits, func(a, b hit) int {
		return cmp.Or(cmp.Compare(a.rank, b.rank), strings.Compare(norm(a.Name()), norm(b.Name())))
	})
	out := make([]Country, len(hits))
	for i, h := range hits {
		out[i] = h.Country
	}
	return out
}
