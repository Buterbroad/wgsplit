package match

import "testing"

func TestNormalize(t *testing.T) {
	good := map[string]string{
		"https://openai.com":            "openai.com",
		"HTTPS://Gemini.Google.com/app": "gemini.google.com",
		"*.OpenAI.com.":                 "*.openai.com",
		"example.com:443":               "example.com",
		"пример.рф":                     "xn--e1afmkfd.xn--p1ai",
	}
	for in, want := range good {
		if got, err := Normalize(in); err != nil || got != want {
			t.Errorf("%q: %q, %v; нужно %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "*", "*.com", "a.*.com", "1.2.3.4", "bad host.com"} {
		if got, err := Normalize(in); err == nil {
			t.Errorf("%q принято как %q", in, got)
		}
	}
}

func TestMatch(t *testing.T) {
	m, err := New([]string{"claude.ai", "*.openai.com"})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"claude.ai.": true, "CLAUDE.AI": true, "www.claude.ai": false,
		"openai.com": false, "a.b.openai.com": true, "notopenai.com": false,
		"openai.com.evil.net": false, "com": false,
	} {
		if _, got := m.Match(name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
