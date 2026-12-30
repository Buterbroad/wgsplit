// Package version — номер версии и сведения о сборке.
package version

import (
	_ "embed"
	"runtime"
	"runtime/debug"
	"strings"
)

// Repo — страница программы.
const Repo = "https://github.com/Buterbroad/wgsplit"

//go:embed VERSION
var number string

// Info — сведения о сборке для окна и команды version.
type Info struct {
	Version  string `json:"version"`
	Commit   string `json:"commit"` // пусто, если собрано не из git
	Platform string `json:"platform"`
	Go       string `json:"go"`
	Repo     string `json:"repo"`
}

func Get() Info {
	i := Info{Version: strings.TrimSpace(number), Platform: runtime.GOOS + "/" + runtime.GOARCH, Go: strings.TrimPrefix(runtime.Version(), "go"), Repo: Repo}
	b, ok := debug.ReadBuildInfo()
	if !ok {
		return i
	}
	dirty := false
	for _, s := range b.Settings {
		switch s.Key {
		case "vcs.revision":
			i.Commit = s.Value[:min(len(s.Value), 7)]
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if dirty && i.Commit != "" {
		i.Commit += "+"
	}
	return i
}
