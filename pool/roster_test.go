package pool

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/nadoo/glider/rule"
)

func TestIndexesFollowHealthAndSwap(t *testing.T) {
	for _, strategy := range []string{"random", "rr", "dh", "ha", "lha", "wrr"} {
		t.Run(strategy, func(t *testing.T) {
			p := New(rule.Strategy{Check: "disable", Strategy: strategy})
			defer p.Close()
			if err := p.Swap([]string{"pin-test://a", "pin-test://b"}); err != nil {
				t.Fatal(err)
			}
			a, b := p.list()[0], p.list()[1]
			if p.PickEnabled() == nil {
				t.Fatal("empty pool")
			}
			a.Disable()
			if p.PickEnabled() != b || p.nextExcluding("target", nil) != b {
				t.Fatal("cached disabled node")
			}
			b.Disable()
			if p.PickEnabled() != nil {
				t.Fatal("expected strict pick to fail")
			}
			if p.nextExcluding("target", nil) == nil {
				t.Fatal("lost normal dial fallback")
			}
			b.Enable()
			a.Enable()
			first := p.nextExcluding("target", nil)
			next := p.nextExcluding("target", map[*rule.Forwarder]struct{}{first: {}})
			if next == nil || first == next {
				t.Fatal("retry did not exclude tried node")
			}
			if err := p.Swap([]string{"pin-test://b", "pin-test://c"}); err != nil {
				t.Fatal(err)
			}
			if p.LookupPin(NodeKey(a.URL())) != nil || p.LookupPin(NodeKey(b.URL())) != b {
				t.Fatal("stale pin index")
			}
			if total, up, gen := p.Stats(); total != 2 || up != 2 || gen != 2 {
				t.Fatal(total, up, gen)
			}
		})
	}
}

func TestRosterUnderConcurrentRefresh(t *testing.T) {
	p := New(rule.Strategy{Check: "disable", Strategy: "random"})
	defer p.Close()
	if err := p.Swap([]string{"pin-test://a", "pin-test://b"}); err != nil {
		t.Fatal(err)
	}
	stable := p.list()[0]
	key := NodeKey(stable.URL())
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 250; j++ {
				if p.LookupPin(key) != stable || p.PickEnabled() == nil || p.nextExcluding("", nil) == nil {
					t.Error("invalid snapshot")
					return
				}
				_ = p.Nodes()
			}
		}()
	}
	for i := 0; i < 25; i++ {
		stable.Disable()
		if err := p.Swap([]string{"pin-test://a", fmt.Sprintf("pin-test://b%d", i)}); err != nil {
			t.Fatal(err)
		}
		stable.Enable()
	}
	wg.Wait()
}

func TestRecoveryDelay(t *testing.T) {
	for i, want := range []time.Duration{30, 60, 120, 240, 480, 600, 600} {
		if got := recoveryDelay(10*time.Minute, i+1); got != want*time.Second {
			t.Fatalf("after failure %d: %v", i+1, got)
		}
	}
	if recoveryDelay(2*time.Second, 3) != 2*time.Second {
		t.Fatal("short interval extended")
	}
	if recoveryDelay(time.Hour, 20) != 10*time.Minute {
		t.Fatal("unbounded recovery delay")
	}
}

func BenchmarkPoolSelection(b *testing.B) {
	for _, n := range []int{449, 2000} {
		p := New(rule.Strategy{Check: "disable", Strategy: "random"})
		var urls []string
		for i := 0; i < n; i++ {
			urls = append(urls, fmt.Sprintf("pin-test://node%d.example.test:443?mode=example&flag=1234567890", i))
		}
		if err := p.Swap(urls); err != nil {
			b.Fatal(err)
		}
		key := p.Nodes()[n-1].Key
		p.nextExcluding("example.test:443", nil)
		b.Run(fmt.Sprintf("random_%d", n), func(b *testing.B) {
			for b.Loop() {
				p.nextExcluding("example.test:443", nil)
			}
		})
		b.Run(fmt.Sprintf("last_pin_%d", n), func(b *testing.B) {
			for b.Loop() {
				p.lookupPin(key)
			}
		})
		p.Close()
	}
}
