package pool

import (
	"errors"
	"testing"

	"github.com/nadoo/glider/proxy"
	"github.com/nadoo/glider/rule"
)

func init() {
	proxy.RegisterDialer("pin-test", func(rawURL string, _ proxy.Dialer) (proxy.Dialer, error) {
		return &lifecycleDialer{addr: rawURL}, nil
	})
}

func TestNodeKeyStableAndShort(t *testing.T) {
	a := NodeKey("vless://uuid@example.com:443?security=reality")
	b := NodeKey("vless://uuid@example.com:443?security=reality")
	c := NodeKey("vless://other@example.com:443?security=reality")
	if a != b || len(a) != pinKeyLen {
		t.Fatalf("key %q len %d", a, len(a))
	}
	if a == c {
		t.Fatal("different nodes must not share a key")
	}
}

func TestDialWithPinSelectsThatNode(t *testing.T) {
	p := New(rule.Strategy{Check: "disable"})
	if err := p.Swap([]string{"pin-test://one", "pin-test://two"}); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	nodes := p.Nodes()
	if len(nodes) != 2 || nodes[0].Key == "" || nodes[0].Key == nodes[1].Key {
		t.Fatalf("nodes keys: %+v", nodes)
	}
	_, d, err := p.DialWithPin("tcp", "example.com:443", nodes[1].Key)
	if err == nil {
		t.Fatal("stub dialer should fail")
	}
	fw, ok := d.(*rule.Forwarder)
	if !ok || NodeKey(fw.URL()) != nodes[1].Key {
		t.Fatalf("pinned dialer = %v err=%v", d, err)
	}
	_, _, err = p.DialWithPin("tcp", "example.com:443", "deadbeef00")
	if !errors.Is(err, errUnknownPin) {
		t.Fatalf("unknown pin err=%v", err)
	}
}

func TestPickEnabledPrefersHealthy(t *testing.T) {
	p := New(rule.Strategy{Check: "disable"})
	if err := p.Swap([]string{"pin-test://one", "pin-test://two"}); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	p.list()[0].Disable()
	got := p.PickEnabled()
	if got == nil || NodeKey(got.URL()) != p.Nodes()[1].Key {
		t.Fatalf("pick = %v", got)
	}
}

func TestDialWithoutPinStillWorks(t *testing.T) {
	p := New(rule.Strategy{Check: "disable", Strategy: "random"})
	if err := p.Swap([]string{"pin-test://one"}); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	_, d, err := p.Dial("tcp", "example.com:443")
	fw, ok := d.(*rule.Forwarder)
	if !ok || NodeKey(fw.URL()) != p.Nodes()[0].Key {
		t.Fatalf("dial = %v err=%v", d, err)
	}
}

func TestLookupPin(t *testing.T) {
	p := New(rule.Strategy{Check: "disable"})
	if err := p.Swap([]string{"pin-test://one"}); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	key := p.Nodes()[0].Key
	if p.LookupPin(key) == nil || p.LookupPin("nope") != nil {
		t.Fatal("lookup")
	}
}
