package tunnel

import (
	"testing"

	"wgsplit/internal/wgconf"
)

func TestValidate(t *testing.T) {
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE="
	check := func(params string) error {
		c, err := wgconf.Parse("[Interface]\nPrivateKey=" + key + "\nAddress=10.0.0.2\n" + params +
			"[Peer]\nPublicKey=" + key + "\nEndpoint=203.0.113.2:51820\n")
		if err != nil {
			t.Fatal(err)
		}
		return Validate(c)
	}
	hp := "HeaderProtectionKey = " + key + "\n"
	for _, ok := range []string{"", "Jc=4\nJmin=40\nJmax=70\nI1=<b 0x0a><r 8><rd 4><rc 4><t>\n", hp + "S1=12\nS2=12\nS3=12\nS4=12\nRandomTrailers=on\n"} {
		if err := check(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{hp, "H1=5-10\nH2=7\n", "Jmin=70\nJmax=40\n", "I1=<zz 1>\n"} {
		if check(bad) == nil {
			t.Errorf("должно отклоняться: %q", bad)
		}
	}
}
