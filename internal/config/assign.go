package config

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"wgsplit/internal/country"
	"wgsplit/internal/i18n"
	"wgsplit/internal/match"
)

// Виды назначений.
const (
	TargetCountry = "country"
	TargetService = "service"
	TargetDomain  = "domain"
	TargetCIDR    = "cidr"
)

// Assignment — что отправить через туннель конкретного профиля.
type Assignment struct {
	Profile string
	Kind    string
	Target  string
	Prefix  netip.Prefix // только у TargetCIDR
}

var profileRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)

func parsePrefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, aerr := netip.ParseAddr(s)
		if aerr != nil {
			return p, err
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	return p.Masked(), nil
}

// ParseTarget определяет вид назначения: код страны, подсеть, домен или сервис из базы.
func ParseTarget(s string) (a Assignment, err error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if _, ok := country.Get(s); ok {
		return Assignment{Kind: TargetCountry, Target: s}, nil
	}
	if p, err := parsePrefix(s); err == nil {
		if p.Bits() <= 1 {
			return a, i18n.Errorf("assign: %s перехватит весь трафик", s)
		}
		return Assignment{Kind: TargetCIDR, Target: p.String(), Prefix: p}, nil
	}
	if strings.Contains(s, ".") {
		n, err := match.Normalize(s)
		return Assignment{Kind: TargetDomain, Target: n}, err
	}
	if !serviceRe.MatchString(s) {
		return a, i18n.Errorf("assign: недопустимое назначение %q", s)
	}
	return Assignment{Kind: TargetService, Target: s}, nil
}

func parseAssign(s string) (Assignment, error) {
	profile, target, ok := strings.Cut(s, "=")
	profile = strings.TrimSpace(profile)
	if !ok || !profileRe.MatchString(profile) {
		return Assignment{}, i18n.Errorf("assign: ожидалось профиль=назначение, получено %q", s)
	}
	a, err := ParseTarget(target)
	a.Profile = profile
	return a, err
}

// Assignments — разобранный список assign. Одно назначение не может
// принадлежать двум туннелям сразу.
func (r *Rules) Assignments() ([]Assignment, error) {
	var out []Assignment
	seen := map[string]string{}
	for _, s := range r.Assign {
		a, err := parseAssign(s)
		if err != nil {
			return nil, err
		}
		if was, ok := seen[a.Target]; ok {
			return nil, i18n.Errorf("assign: %s назначено дважды: %s и %s", a.Target, was, a.Profile)
		}
		seen[a.Target] = a.Profile
		out = append(out, a)
	}
	return out, nil
}

// Assigned — назначения одного профиля.
func (r *Rules) Assigned(profile string) []string {
	out := []string{}
	list, _ := r.Assignments()
	for _, a := range list {
		if a.Profile == profile {
			out = append(out, a.Target)
		}
	}
	return out
}

func normAssign(s string) (string, error) {
	a, err := parseAssign(s)
	return a.Profile + "=" + a.Target, err
}

// Assign отдаёт назначения профилю, забирая их у прежнего. Пустой profile
// только снимает назначения.
func Assign(path, profile string, targets []string) error {
	r, err := Load(path)
	if err != nil {
		return err
	}
	have, err := r.Assignments()
	if err != nil {
		return err
	}
	var gone, fresh []string
	for _, t := range targets {
		a, err := ParseTarget(t)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(have, func(h Assignment) bool { return h.Target == a.Target })
		if i >= 0 && have[i].Profile == profile {
			continue
		}
		if i >= 0 {
			gone = append(gone, have[i].Profile+"="+a.Target)
		} else if profile == "" {
			return i18n.Errorf("%s никакому туннелю не назначено", a.Target)
		}
		if profile != "" {
			fresh = append(fresh, profile+"="+a.Target)
		}
	}
	if _, err := editList(path, "assign", gone, false, normAssign); err != nil {
		return err
	}
	_, err = editList(path, "assign", fresh, true, normAssign)
	return err
}
