package pool

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/nadoo/glider/proxy"
	"github.com/nadoo/glider/rule"

	"github.com/datehoer/subpool/pkg/xlog"
)

const pinKeyLen = 10

var errUnknownPin = errors.New("unknown pin")

// NodeKey is a stable opaque id for a forwarder URL. Same node after a reload keeps the same key.
func NodeKey(forwardURL string) string {
	sum := sha256.Sum256([]byte(forwardURL))
	return hex.EncodeToString(sum[:(pinKeyLen+1)/2])[:pinKeyLen]
}

func (p *HotPool) lookupPin(pin string) *rule.Forwarder {
	pin = strings.TrimSpace(pin)
	if pin == "" {
		return nil
	}
	return p.current.Load().pins[pin]
}

// LookupPin returns the node for a pin key, or nil.
func (p *HotPool) LookupPin(pin string) *rule.Forwarder {
	return p.lookupPin(pin)
}

// PickEnabled selects a healthy node, or nil when none are healthy.
func (p *HotPool) PickEnabled() *rule.Forwarder {
	cands := p.current.Load().enabled()
	if len(cands) == 0 {
		return nil
	}
	if len(cands) == 1 {
		return cands[0]
	}
	return p.pickRandom(cands)
}

// DialWithPin dials through one node when pin is set; otherwise it uses the pool strategy.
// A pin always targets that node, even if health checks currently mark it down.
func (p *HotPool) DialWithPin(network, addr, pin string) (net.Conn, proxy.Dialer, error) {
	pin = strings.TrimSpace(pin)
	if pin == "" {
		return p.Dial(network, addr)
	}
	d := p.lookupPin(pin)
	if d == nil {
		if p.accessLog {
			xlog.Accessf("tcp %s FAIL pin unknown", addr)
		}
		return nil, noForwarder, fmt.Errorf("%w %s", errUnknownPin, pin)
	}
	retries := p.dialRetries
	if retries <= 0 {
		retries = 1
	}
	var lastErr error
	start := time.Now()
	for i := 0; i < retries; i++ {
		c, err := d.Dial(network, addr)
		if err == nil {
			p.dialOK.Add(1)
			if i > 0 {
				p.dialRetry.Add(1)
			}
			if p.accessLog {
				xlog.Accessf("tcp %s via %s pin=%s ok %dms tries=%d", addr, d.Addr(), pin, time.Since(start).Milliseconds(), i+1)
			}
			return c, d, nil
		}
		lastErr = err
		p.dialFail.Add(1)
		xlog.Debugf("[pool] dial %s via pin %s (%s) failed (%d/%d): %v", addr, pin, d.Addr(), i+1, retries, err)
	}
	if p.accessLog {
		xlog.Accessf("tcp %s via %s pin=%s FAIL %dms err=%v", addr, d.Addr(), pin, time.Since(start).Milliseconds(), lastErr)
	}
	return nil, d, lastErr
}

// Stat is the public node record for a forwarder, including its pin key.
func (p *HotPool) Stat(f *rule.Forwarder) NodeStat {
	if f == nil {
		return NodeStat{}
	}
	return p.nodeStat(f)
}

func (p *HotPool) nodeStat(f *rule.Forwarder) NodeStat {
	m, ok := p.current.Load().meta[f]
	if !ok {
		m = describe(f)
	}
	var reason string
	if v := m.checkError.Load(); v != nil {
		reason = *v
	}
	return NodeStat{
		CheckError: reason,
		URL:        f.URL(),
		Key:        m.key,
		Addr:       f.Addr(),
		Kind:       m.kind,
		Enabled:    f.Enabled(),
		LatencyMs:  f.Latency() / int64(time.Millisecond),
		Failures:   f.Failures(),
	}
}
