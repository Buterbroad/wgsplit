package paths

import (
	"os"
	"path/filepath"

	"wgsplit/internal/i18n"

	"golang.org/x/sys/windows"
)

func root() string {
	d, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		d = os.Getenv("ProgramData")
	}
	return filepath.Join(d, "wgsplit")
}

func Default() Paths {
	r := root()
	return Paths{
		Config: r,
		State:  filepath.Join(r, "state"),
		Log:    filepath.Join(r, "logs", "wgsplit.log"),
		Socket: filepath.Join(r, "state", "wgsplit.sock"),
	}
}

// protect оставляет доступ только SYSTEM и администраторам: в каталоге лежат
// приватные ключи и управляющий сокет.
func protect(p Paths) error {
	sd, err := windows.SecurityDescriptorFromString("O:BAG:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(p.Config, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil)
}

func RequireAdmin() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return i18n.New("нужны права администратора: откройте терминал через «Запуск от имени администратора»")
	}
	return nil
}
