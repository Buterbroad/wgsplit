package version

import (
	"regexp"
	"testing"
)

func TestVersion(t *testing.T) {
	if v := Get().Version; !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(v) {
		t.Errorf("версия %q", v)
	}
}
