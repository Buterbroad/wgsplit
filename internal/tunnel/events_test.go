package tunnel

import (
	"testing"

	"golang.zx2c4.com/wireguard/tun"
)

type fakeEvents struct {
	tun.Device
	c chan tun.Event
}

func (f fakeEvents) Events() <-chan tun.Event { return f.c }

// До Up событие «поднят» не должно включать WireGuard раньше маршрутов.
func TestEventsWaitForUp(t *testing.T) {
	f := fakeEvents{c: make(chan tun.Event)}
	tr := track(f)
	f.c <- tun.EventUp
	f.c <- tun.EventUp | tun.EventMTUUpdate
	if e := <-tr.Events(); e != tun.EventMTUUpdate {
		t.Fatalf("до Up пришло %v", e)
	}
	tr.ready.Store(true)
	f.c <- tun.EventUp
	if e := <-tr.Events(); e != tun.EventUp {
		t.Fatalf("после Up пришло %v", e)
	}
	close(f.c)
	if _, ok := <-tr.Events(); ok {
		t.Fatal("канал не закрыт")
	}
}
