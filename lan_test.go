package nova

import (
	"os"
	"testing"
	"time"
)

// TestLAN sends to the local network, so it only runs on request. This keeps it on this device:
//
//	go test -c -o lan.test . && unshare -rn sh -c 'ip link set lo up; ip link add lan0 type dummy;
//	ip addr add 10.9.9.1/24 dev lan0; ip link set lan0 up; NOVA_LAN=1 ./lan.test -test.run LAN'
func TestLAN(t *testing.T) {
	if os.Getenv("NOVA_LAN") == "" {
		t.Skip("NOVA_LAN is not set")
	}
	store := &MemoryStore{}
	key, _ := newKey(t)
	id := must(must(NewDraft(store, "Index", nil))(t).Publish(t.Context(), key))(t).ID()
	s := must(Serve(t.Context(), []Share{{Store: store}}, &ServerOptions{LAN: true}))(t)
	defer s.Close()
	c := newClient(t, ClientOptions{LAN: true, DiscoveryTime: 3 * time.Second})
	must(c.Open(t.Context(), id.String(), nil))(t)
}
