package main

import (
	"os"

	"wgsplit/internal/gui"
	"wgsplit/internal/gui/remote"
)

// gui-helper запускает окно wgsplit.app через запрос пароля администратора.
func init() {
	extra = map[string]func([]string) error{"gui-helper": func(args []string) error {
		pos, err := parse(flags("gui-helper"), args, 1, 1)
		if err != nil {
			return err
		}
		self, err := os.Executable()
		if err != nil {
			return err
		}
		return remote.Serve(pos[0], gui.New(p, self))
	}}
}
