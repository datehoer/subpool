package pool

import (
	"strings"
	"sync"
	"sync/atomic"

	"github.com/nadoo/glider/rule"
)

// All indexes are published with their forwarders in a single atomic store.
// Health is mutable, so build its ordered subset lazily after each status change.
type roster struct {
	all     []*rule.Forwarder
	pins    map[string]*rule.Forwarder
	meta    map[*rule.Forwarder]*nodeInfo
	gen     uint64
	mu      sync.Mutex
	healthy atomic.Pointer[[]*rule.Forwarder]
}

type nodeInfo struct {
	key, kind  string
	checkError atomic.Pointer[string]
}

func describe(f *rule.Forwarder) *nodeInfo {
	var kinds []string
	chain, _, _ := strings.Cut(f.URL(), "#")
	for _, part := range strings.Split(chain, ",") {
		if kind, _, ok := strings.Cut(part, "://"); ok {
			kinds = append(kinds, kind)
		}
	}
	return &nodeInfo{key: NodeKey(f.URL()), kind: strings.Join(kinds, "+")}
}

func newRoster(all []*rule.Forwarder, old *roster) *roster {
	r := &roster{
		all: all, gen: old.gen + 1,
		pins: make(map[string]*rule.Forwarder, len(all)),
		meta: make(map[*rule.Forwarder]*nodeInfo, len(all)),
	}
	for _, f := range all {
		m, ok := old.meta[f]
		if !ok {
			m = describe(f)
		}
		r.meta[f] = m
		if _, seen := r.pins[m.key]; !seen {
			r.pins[m.key] = f
		}
	}
	return r
}

func (r *roster) enabled() []*rule.Forwarder {
	if v := r.healthy.Load(); v != nil {
		return *v
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if v := r.healthy.Load(); v != nil {
		return *v
	}
	enabled := make([]*rule.Forwarder, 0, len(r.all))
	for _, f := range r.all {
		if f.Enabled() {
			enabled = append(enabled, f)
		}
	}
	r.healthy.Store(&enabled)
	return enabled
}

func (r *roster) invalidate() {
	// Serialize with the slow path so a scan cannot overwrite an invalidation.
	r.mu.Lock()
	r.healthy.Store(nil)
	r.mu.Unlock()
}
