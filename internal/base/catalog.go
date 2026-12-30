package base

import (
	"slices"
	"strings"
)

// Service — сервис для показа в окне и командной строке.
type Service struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Rules int    `json:"rules"`
	Site  string `json:"site"` // адрес для проверки
}

// popular — подсказки, пока пользователь ничего не искал.
var popular = []Service{
	{ID: "openai", Title: "ChatGPT", Site: "chatgpt.com"},
	{ID: "anthropic", Title: "Claude", Site: "claude.ai"},
	{ID: "google-gemini", Title: "Google Gemini", Site: "gemini.google.com"},
	{ID: "telegram", Title: "Telegram", Site: "telegram.org"},
	{ID: "discord", Title: "Discord", Site: "discord.com"},
	{ID: "youtube", Title: "YouTube", Site: "www.youtube.com"},
	{ID: "whatsapp", Title: "WhatsApp", Site: "www.whatsapp.com"},
	{ID: "instagram", Title: "Instagram", Site: "www.instagram.com"},
	{ID: "facebook", Title: "Facebook", Site: "www.facebook.com"},
	{ID: "x", Title: "X (Twitter)", Site: "x.com"},
	{ID: "tiktok", Title: "TikTok", Site: "www.tiktok.com"},
	{ID: "signal", Title: "Signal", Site: "signal.org"},
	{ID: "viber", Title: "Viber", Site: "www.viber.com"},
	{ID: "netflix", Title: "Netflix", Site: "www.netflix.com"},
	{ID: "spotify", Title: "Spotify", Site: "open.spotify.com"},
	{ID: "twitch", Title: "Twitch", Site: "www.twitch.tv"},
	{ID: "soundcloud", Title: "SoundCloud", Site: "soundcloud.com"},
	{ID: "steam", Title: "Steam", Site: "store.steampowered.com"},
	{ID: "epicgames", Title: "Epic Games", Site: "www.epicgames.com"},
	{ID: "roblox", Title: "Roblox", Site: "www.roblox.com"},
	{ID: "github", Title: "GitHub", Site: "github.com"},
	{ID: "docker", Title: "Docker", Site: "www.docker.com"},
	{ID: "notion", Title: "Notion", Site: "www.notion.com"},
	{ID: "linkedin", Title: "LinkedIn", Site: "www.linkedin.com"},
	{ID: "reddit", Title: "Reddit", Site: "www.reddit.com"},
	{ID: "perplexity", Title: "Perplexity", Site: "www.perplexity.ai"},
	{ID: "xai", Title: "Grok", Site: "grok.com"},
}

// aliases — привычные названия, которых нет в именах базы.
var aliases = map[string]string{
	"телеграм": "telegram", "телега": "telegram", "дискорд": "discord", "ютуб": "youtube", "ютюб": "youtube",
	"вотсап": "whatsapp", "ватсап": "whatsapp", "инстаграм": "instagram", "фейсбук": "facebook", "твиттер": "x",
	"тикток": "tiktok", "сигнал": "signal", "вайбер": "viber", "нетфликс": "netflix", "спотифай": "spotify",
	"твич": "twitch", "стим": "steam", "роблокс": "roblox", "гитхаб": "github", "линкедин": "linkedin",
	"реддит": "reddit", "гугл": "google", "chatgpt": "openai", "claude": "anthropic", "grok": "xai",
	"чатгпт": "openai", "гпт": "openai", "gpt": "openai", "клод": "anthropic", "gemini": "google-gemini", "гемини": "google-gemini", "джемини": "google-gemini",
}

// extra — чего нет в списках базы, но без чего сервисы работают не полностью:
// проверка Cloudflare при входе, голос ChatGPT, поддержка Claude, запросы Gemini.
var extra = map[string][]Rule{
	"openai":        {{Domain, "livekit.cloud"}, {Full, "challenges.cloudflare.com"}},
	"anthropic":     {{Domain, "intercom.io"}, {Full, "challenges.cloudflare.com"}},
	"google-gemini": {{Domain, "clients6.google.com"}},
}

// Lists — адреса со списками подсетей сервиса, которые он публикует сам. IP
// голосового режима ChatGPT приходят внутри WebRTC, а не из DNS.
func Lists(id string) []string {
	if id == "openai" {
		return []string{"https://openai.com/chatgpt-voice.json"}
	}
	return nil
}

// Service описывает сервис по имени списка в базе.
func (b *Base) Service(id string) Service {
	s := Service{ID: id, Title: id}
	if i := slices.IndexFunc(popular, func(p Service) bool { return p.ID == id }); i >= 0 {
		s = popular[i]
	}
	s.Rules = b.Count(id)
	if s.Site == "" {
		for _, r := range b.Rules(id) {
			if r.Kind == Domain || r.Kind == Full {
				s.Site = r.Value
				break
			}
		}
	}
	return s
}

// Find узнаёт сервис по имени списка, названию или привычному имени.
func (b *Base) Find(name string) (id string, ok bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	if b.Has(name) {
		return name, true
	}
	if id := aliases[name]; b.Has(id) {
		return id, true
	}
	for _, p := range popular {
		if strings.ToLower(p.Title) == name && b.Has(p.ID) {
			return p.ID, true
		}
	}
	return "", false
}

// Search ищет по названию и по точному домену; пустой запрос даёт популярные.
func (b *Base) Search(q string, limit int) []Service {
	q = strings.ToLower(strings.TrimSpace(q))
	out := []Service{}
	if q == "" {
		for _, p := range popular {
			if b.Has(p.ID) {
				out = append(out, b.Service(p.ID))
			}
		}
		return out
	}
	var ids []string
	add := func(id string) {
		if b.Has(id) && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	for a, id := range aliases {
		if strings.HasPrefix(a, q) {
			add(id)
		}
	}
	slices.Sort(ids)
	for _, p := range popular {
		if strings.Contains(strings.ToLower(p.Title), q) {
			add(p.ID)
		}
	}
	add(q)
	var starts, contains, domains []string
	for id := range b.lists {
		// geolocation-* и tld-* — это «почти весь интернет», для них есть режимы.
		if strings.HasPrefix(id, "geolocation-") || strings.HasPrefix(id, "tld-") {
			continue
		}
		switch {
		case strings.HasPrefix(id, q):
			starts = append(starts, id)
		case strings.Contains(id, q):
			contains = append(contains, id)
		case strings.Contains(q, ".") && !strings.HasPrefix(id, "category-") && slices.ContainsFunc(b.Rules(id), func(r Rule) bool {
			return r.Value == q || r.Kind == Domain && strings.HasSuffix(q, "."+r.Value)
		}):
			domains = append(domains, id)
		}
	}
	slices.SortFunc(domains, func(x, y string) int { return b.Count(x) - b.Count(y) })
	for _, l := range [][]string{starts, contains} {
		slices.Sort(l)
	}
	for _, id := range slices.Concat(starts, contains, domains) {
		add(id)
	}
	for _, id := range ids[:min(limit, len(ids))] {
		out = append(out, b.Service(id))
	}
	return out
}
