package paths

import (
	"os"

	"wgsplit/internal/i18n"
)

func Default() Paths {
	return Paths{
		Config: "/etc/wgsplit",
		State:  "/var/lib/wgsplit",
		Log:    "/var/log/wgsplit/wgsplit.log",
		Socket: "/run/wgsplit/wgsplit.sock",
	}
}

func protect(p Paths) error { return os.Chmod(p.Profiles(), 0o700) }

func RequireAdmin() error {
	if os.Geteuid() != 0 {
		return i18n.New("нужны права root: запустите через sudo")
	}
	return nil
}
