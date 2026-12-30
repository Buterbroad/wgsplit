package config

import (
	"os"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"wgsplit/internal/match"
)

// moved — пресеты прежних версий, ставшие обычными сервисами базы.
var moved = map[string]struct {
	service string
	domains []string // что было в пресете: остальное пользователь вписал сам
}{
	"openai": {"openai", []string{"chatgpt.com", "*.chatgpt.com", "openai.com", "*.openai.com", "*.oaistatic.com", "*.oaiusercontent.com",
		"*.oaistatsig.com", "*.livekit.cloud", "challenges.cloudflare.com"}},
	"claude": {"anthropic", []string{"claude.ai", "*.claude.ai", "claude.com", "*.claude.com", "claude.app", "*.claude.app", "anthropic.com", "*.anthropic.com",
		"*.claudeusercontent.com", "*.claudemcpcontent.com", "*.intercom.io", "challenges.cloudflare.com"}},
	"gemini": {"google-gemini", []string{"gemini.google.com", "*.gemini.google.com", "aistudio.google.com", "*.aistudio.google.com", "notebooklm.google.com",
		"ai.google.dev", "generativelanguage.googleapis.com", "*.clients6.google.com"}},
}

const voiceURL = "https://openai.com/chatgpt-voice.json"

// Migrate переносит пресеты OpenAI, Claude и Gemini в services: включённые
// добавляются, выключенные просто исчезают. Прежний файл остаётся рядом с
// окончанием .bak. Файл, который не удаётся разобрать построчно, не меняется:
// пресеты в нём продолжают работать по-старому.
func Migrate(path string) error {
	src, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	r, err := Parse(src)
	if err != nil {
		return nil // об ошибке в файле скажет тот, кому он нужен
	}
	out, ok := migrate(src, r)
	if !ok {
		return nil
	}
	if err := WriteAtomic(path+".bak", src, 0o600); err != nil {
		return err
	}
	return WriteAtomic(path, out, 0o644)
}

func migrate(src []byte, r *Rules) (out []byte, ok bool) {
	var names []string
	for _, n := range []string{"openai", "claude", "gemini"} {
		p, have := r.Presets[n]
		if have && !slices.ContainsFunc(p.PrefixURLs, func(u string) bool { return u != voiceURL }) {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return nil, false
	}
	out, ok = cutPresets(src, names)
	if !ok {
		return nil, false
	}
	add := func(list, item string) bool {
		next, changed, err := editOne(out, list, item, true, func(s string) (string, error) { return strings.ToLower(s), nil })
		if changed {
			out = next
		}
		return err == nil
	}
	for _, n := range names {
		p := r.Presets[n]
		if !p.Enabled {
			continue
		}
		if !add("services", moved[n].service) {
			return nil, false
		}
		for _, d := range p.Domains {
			d, err := match.Normalize(d)
			if err != nil {
				return nil, false
			}
			if !slices.Contains(moved[n].domains, d) && !r.Disabled(d) && !add("custom_domains", d) {
				return nil, false
			}
		}
	}
	_, err := Parse(out)
	return out, err == nil
}

// cutPresets вырезает строки пресетов, а если других нет — и сам раздел.
func cutPresets(src []byte, names []string) ([]byte, bool) {
	var doc yaml.Node
	if yaml.Unmarshal(src, &doc) != nil || len(doc.Content) == 0 {
		return nil, false
	}
	type block struct{ from, to int }
	var cut []block
	top := doc.Content[0].Content
	for i := 0; i+1 < len(top); i += 2 {
		if top[i].Value != "presets" {
			continue
		}
		list := top[i+1]
		if list.Kind != yaml.MappingNode || list.Style&yaml.FlowStyle != 0 {
			return nil, false
		}
		for j := 0; j+1 < len(list.Content); j += 2 {
			if k := list.Content[j]; slices.Contains(names, k.Value) {
				cut = append(cut, block{k.Line, lastLine(list.Content[j+1])})
			}
		}
		if len(cut) == len(list.Content)/2 {
			cut = []block{{top[i].Line, lastLine(list)}}
		}
	}
	if len(cut) == 0 {
		return nil, false
	}
	lines := strings.Split(string(src), "\n")
	for _, b := range slices.Backward(cut) {
		to := b.to
		if to < len(lines) && strings.TrimSpace(lines[to]) == "" {
			to++
		}
		lines = slices.Delete(lines, b.from-1, to)
	}
	return []byte(strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n"), true
}

func lastLine(n *yaml.Node) int {
	last := n.Line
	for _, c := range n.Content {
		last = max(last, lastLine(c))
	}
	return last
}
