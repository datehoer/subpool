package pool

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nadoo/glider/proxy"
	"github.com/nadoo/glider/rule"
)

type lifecycleDialer struct {
	addr   string
	closed int
}

func (d *lifecycleDialer) Addr() string { return d.addr }

func (d *lifecycleDialer) Dial(string, string) (net.Conn, error) {
	return nil, errors.New("not implemented")
}

func (d *lifecycleDialer) DialUDP(string, string) (net.PacketConn, error) {
	return nil, errors.New("not implemented")
}

func (d *lifecycleDialer) Close() error {
	d.closed++
	return nil
}

func TestSwapReusesUnchangedAndClosesRetiredForwarders(t *testing.T) {
	proxy.RegisterDialer("lifecycle-test", func(rawURL string, _ proxy.Dialer) (proxy.Dialer, error) {
		return &lifecycleDialer{addr: rawURL}, nil
	})

	p := New(rule.Strategy{Check: "disable"})
	if err := p.Swap([]string{"lifecycle-test://one"}); err != nil {
		t.Fatal(err)
	}
	first := p.list()[0]
	firstDialer := first.Dialer.(*lifecycleDialer)

	if err := p.Swap([]string{"lifecycle-test://one"}); err != nil {
		t.Fatal(err)
	}
	if p.list()[0] != first {
		t.Fatal("unchanged forwarder was recreated")
	}
	if firstDialer.closed != 0 {
		t.Fatalf("unchanged forwarder closed %d times", firstDialer.closed)
	}

	if err := p.Swap([]string{"lifecycle-test://two"}); err != nil {
		t.Fatal(err)
	}
	if firstDialer.closed != 1 {
		t.Fatalf("retired forwarder closed %d times, want 1", firstDialer.closed)
	}
	secondDialer := p.list()[0].Dialer.(*lifecycleDialer)

	p.Close()
	if secondDialer.closed != 1 {
		t.Fatalf("active forwarder closed %d times on shutdown, want 1", secondDialer.closed)
	}
	if p.NextDialer("example.com:80") == nil {
		t.Fatal("listeners still accepting at shutdown need a dialer")
	}
}

func TestSwapWithHealthChecksDisabledEnablesAllForwarders(t *testing.T) {
	proxy.RegisterDialer("lifecycle-test", func(rawURL string, _ proxy.Dialer) (proxy.Dialer, error) {
		return &lifecycleDialer{addr: rawURL}, nil
	})

	p := New(rule.Strategy{Check: "disable"})
	if err := p.Swap([]string{"lifecycle-test://one", "lifecycle-test://two"}); err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	for _, f := range p.list() {
		for i := 0; i < 5; i++ {
			f.IncFailures() // failed dials: with no health check to enable a node again, they must not disable it
		}
	}
	if total, available, _ := p.Stats(); total != 2 || available != 2 {
		t.Fatalf("pool stats = %d total, %d available; want 2, 2", total, available)
	}
}

type countChecker struct{ n atomic.Int32 }

func (c *countChecker) Check(func(string, string) (net.Conn, error)) (time.Duration, error) {
	c.n.Add(1)
	return time.Millisecond, nil
}

// A lone node is checked like any other, and a refresh checks only the nodes it adds.
func TestSwapChecksOnlyNewNodes(t *testing.T) {
	proxy.RegisterDialer("lifecycle-test", func(rawURL string, _ proxy.Dialer) (proxy.Dialer, error) {
		return &lifecycleDialer{addr: rawURL}, nil
	})
	p := New(rule.Strategy{Check: "disable"})
	checks := &countChecker{}
	p.checker = checks
	defer p.Close()
	waitFor := func(want int32) {
		for i := 0; i < 100 && checks.n.Load() < want; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
		if got := checks.n.Load(); got != want {
			t.Fatalf("%d checks, want %d", got, want)
		}
	}
	if err := p.Swap([]string{"lifecycle-test://one"}); err != nil {
		t.Fatal(err)
	}
	waitFor(1)
	if _, available, _ := p.Stats(); available != 1 {
		t.Fatalf("a lone node that passes its check must be available, got %d", available)
	}
	if err := p.Swap([]string{"lifecycle-test://one", "lifecycle-test://two"}); err != nil {
		t.Fatal(err)
	}
	waitFor(2)
	if len(p.loops) != 2 {
		t.Fatalf("%d check loops, want 2", len(p.loops))
	}
}

func TestFailedDialReturnsADialer(t *testing.T) {
	proxy.RegisterDialer("lifecycle-test", func(rawURL string, _ proxy.Dialer) (proxy.Dialer, error) {
		return &lifecycleDialer{addr: rawURL}, nil
	})

	p := New(rule.Strategy{Check: "disable"})
	if err := p.Swap([]string{"lifecycle-test://one"}); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	empty := New(rule.Strategy{Check: "disable"})

	for name, pool := range map[string]*HotPool{"one node": p, "empty": empty} {
		if _, d, err := pool.Dial("tcp", "example.com:80"); err == nil || d == nil {
			t.Fatalf("%s: Dial = (dialer %v, err %v); want an error and a dialer", name, d, err)
		} else {
			_ = d.Addr()
		}
		if _, d, err := pool.DialUDP("udp", "example.com:53"); err == nil || d == nil {
			t.Fatalf("%s: DialUDP = (dialer %v, err %v); want an error and a dialer", name, d, err)
		}
	}
}
