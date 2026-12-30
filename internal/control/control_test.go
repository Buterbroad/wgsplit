package control

import (
	"testing"

	"wgsplit/internal/base"
	"wgsplit/internal/country"
)

func TestTargets(t *testing.T) {
	b, err := base.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got := Targets(b, " "); len(got) != len(country.Codes()) {
		t.Error("без запроса нужны все страны:", len(got))
	}
	for q, want := range map[string]string{"фран": "fr", "США": "us", "disc": "discord", "чили": "cl"} {
		if got := Targets(b, q); len(got) == 0 || got[0].ID != want {
			t.Errorf("%q: %v", q, got)
		}
	}
	if got := Targets(b, "qqqqzz"); got == nil || len(got) != 0 {
		t.Error("окну нужен пустой список, а не null:", got)
	}
}
