package pool

import (
	"context"
	"errors"
	"hash/fnv"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nadoo/glider/proxy"
	sscipher "github.com/nadoo/glider/proxy/ss/cipher"
	"github.com/nadoo/glider/rule"

	"github.com/datehoer/subpool/pkg/xlog"
)

// HotPool is a reloadable proxy.Proxy with stoppable health checks.
type HotPool struct {
	strategy    rule.Strategy
	checker     Checker // nil when -c disables health checks
	dialRetries int
	accessLog   bool

	swapMu  sync.Mutex                             // one Swap or Close at a time
	loops   map[*rule.Forwarder]context.CancelFunc // each node's health-check loop, under swapMu
	current atomic.Pointer[roster]
	index   uint32
	wrrMu   sync.Mutex
	wrrCurr map[*rule.Forwarder]int
	started time.Time

	// stats
	dialOK    atomic.Uint64
	dialFail  atomic.Uint64
	dialRetry atomic.Uint64
}

// StatsSnapshot is exported pool stats for /stats.
type StatsSnapshot struct {
	Generation  uint64 `json:"generation"`
	Total       int    `json:"total_nodes"`
	Available   int    `json:"available_nodes"`
	Strategy    string `json:"strategy"`
	DialRetries int    `json:"dial_retries"`
	DialOK      uint64 `json:"dial_ok"`
	DialFail    uint64 `json:"dial_fail"`
	DialRetry   uint64 `json:"dial_retry"`
	UptimeSec   int64  `json:"uptime_sec"`
	AccessLog   bool   `json:"access_log"`
	CheckEvery  int    `json:"check_interval_sec"`
}

// NodeStat is one node in /stats. The node URL is left out: it holds the node's credentials.
type NodeStat struct {
	URL        string `json:"-"`
	Key        string `json:"key"`
	Addr       string `json:"addr"`
	Kind       string `json:"kind"` // protocols of the chain, e.g. "trojan" or "simple-obfs+ss"
	Enabled    bool   `json:"enabled"`
	LatencyMs  int64  `json:"latency_ms"`
	Failures   uint32 `json:"failures"`
	CheckError string `json:"check_error,omitempty"`
}

// New creates an empty HotPool.
func New(strategy rule.Strategy) *HotPool {
	if strategy.CheckInterval <= 0 {
		strategy.CheckInterval = 600
	}
	if strategy.CheckTimeout <= 0 {
		strategy.CheckTimeout = 10
	}
	if strategy.MaxFailures <= 0 {
		strategy.MaxFailures = 3
	}
	if strategy.DialTimeout <= 0 {
		strategy.DialTimeout = 3
	}
	if strategy.Strategy == "" {
		strategy.Strategy = "rr"
	}
	if strategy.Check == "" {
		strategy.Check = "http://www.msftconnecttest.com/connecttest.txt#expect=200"
	}
	checker, err := newChecker(strategy)
	if err != nil {
		xlog.Warnf("[pool] health check disabled: %v", err)
	}
	p := &HotPool{
		strategy:    strategy,
		checker:     checker,
		dialRetries: 3,
		loops:       make(map[*rule.Forwarder]context.CancelFunc),
		wrrCurr:     make(map[*rule.Forwarder]int),
		started:     time.Now(),
	}
	p.current.Store(&roster{})
	return p
}

// SetDialRetries sets fail-fast retries.
func (p *HotPool) SetDialRetries(n int) {
	if n <= 0 {
		n = 1
	}
	p.dialRetries = n
}

// SetAccessLog enables per-dial access logging.
func (p *HotPool) SetAccessLog(on bool) {
	p.accessLog = on
}

// Swap replaces the pool, keeping unchanged dialers and their check loops.
func (p *HotPool) Swap(forwards []string) error {
	return p.SwapSources([]SourceBatch{{Forwards: forwards}})
}

// SourceBatch is one subscription in a refresh. SwapSources replaces Forwards
// with the accepted subset and falls back only when the whole source is invalid.
type SourceBatch struct {
	Forwards, Previous []string
	Rejected           int
	Retained           bool
}

func (p *HotPool) SwapSources(sources []SourceBatch) error {
	p.swapMu.Lock()
	defer p.swapMu.Unlock()
	old := p.current.Load()
	reusable := make(map[string]*rule.Forwarder, len(old.all))
	for _, f := range old.all {
		reusable[f.URL()] = f
	}
	dialTO := time.Duration(p.strategy.DialTimeout) * time.Second
	relayTO := time.Duration(p.strategy.RelayTimeout) * time.Second
	var fwdrs, added []*rule.Forwarder
	accepted := make(map[string]bool)
	add := func(chain string) bool {
		if ok, seen := accepted[chain]; seen {
			return ok
		}
		accepted[chain] = false
		f := reusable[chain]
		if f == nil {
			if err := validateForwarderChain(chain); err != nil {
				xlog.Warnf("[pool] skip unsupported forwarder %q: %v", chain, err)
				return false
			}
			var err error
			f, err = rule.ForwarderFromURL(chain, p.strategy.IntFace, dialTO, relayTO)
			if err != nil {
				xlog.Warnf("[pool] skip invalid forwarder %q: %v", chain, err)
				return false
			}
			boundTCP(f, p.strategy)
			if p.checker != nil {
				f.SetMaxFailures(uint32(p.strategy.MaxFailures))
			}
			f.AddHandler(p.logStatus)
			added = append(added, f)
		} else {
			delete(reusable, chain)
		}
		accepted[chain] = true
		fwdrs = append(fwdrs, f)
		return true
	}
	for i := range sources {
		s := &sources[i]
		batch := make([]string, 0, len(s.Forwards))
		s.Rejected, s.Retained = 0, false
		for _, url := range s.Forwards {
			if add(url) {
				batch = append(batch, url)
			} else {
				s.Rejected++
			}
		}
		if len(batch) == 0 {
			for _, url := range s.Previous {
				if add(url) {
					batch = append(batch, url)
				}
			}
			s.Retained = len(batch) > 0
		}
		s.Forwards = batch
	}
	if len(fwdrs) == 0 {
		return errors.New("no valid forwarders after parse")
	}

	if p.checker == nil {
		for _, f := range added {
			f.Enable()
		}
	}
	next := newRoster(fwdrs, old)
	p.current.Store(next)
	p.wrrMu.Lock()
	p.wrrCurr = make(map[*rule.Forwarder]int)
	p.wrrMu.Unlock()
	for _, f := range reusable {
		if cancel, ok := p.loops[f]; ok {
			cancel()
			delete(p.loops, f)
		}
		closeForwarders([]*rule.Forwarder{f})
	}
	if p.checker != nil {
		for _, f := range added {
			ctx, cancel := context.WithCancel(context.Background())
			p.loops[f] = cancel
			go p.checkLoop(ctx, f, next.meta[f])
		}
	}
	xlog.Infof("[pool] gen=%d loaded %d nodes (%d new, %d retired), strategy=%s, dial-retries=%d, check every %ds",
		next.gen, len(fwdrs), len(added), len(reusable), p.strategy.Strategy, p.dialRetries, p.strategy.CheckInterval)
	return nil
}

// Close stops the health checks and closes the nodes' clients. The nodes stay in the pool, so a
// listener still accepting during shutdown gets a dialer rather than nil.
func (p *HotPool) Close() {
	p.swapMu.Lock()
	defer p.swapMu.Unlock()
	for f, cancel := range p.loops {
		cancel()
		delete(p.loops, f)
	}
	closeForwarders(p.list())
}

type dialerCloser interface {
	Close() error
}

func closeForwarders(forwarders []*rule.Forwarder) {
	for _, f := range forwarders {
		closer, ok := f.Dialer.(dialerCloser)
		if !ok {
			continue
		}
		if err := closer.Close(); err != nil {
			xlog.Warnf("[pool] close retired forwarder failed: %v", err)
		}
	}
}

func (p *HotPool) list() []*rule.Forwarder { return p.current.Load().all }

func (p *HotPool) logStatus(fw *rule.Forwarder) {
	r := p.current.Load()
	if _, ok := r.meta[fw]; !ok {
		return
	}
	r.invalidate()
	if fw.Enabled() {
		xlog.Infof("[状态] %s 开启", fw.Addr())
	} else {
		xlog.Warnf("[状态] %s 关闭", fw.Addr())
	}
}

// --- proxy.Proxy ---

// glider's HTTP and SOCKS5 servers log dialer.Addr() when a dial fails, so a failed Dial returns
// the last forwarder it tried, or this empty one; a nil dialer there crashes the process.
var noForwarder = &rule.Forwarder{}

func (p *HotPool) Dial(network, addr string) (net.Conn, proxy.Dialer, error) {
	return p.DialContext(context.Background(), network, addr)
}

func (p *HotPool) DialContext(ctx context.Context, network, addr string) (net.Conn, proxy.Dialer, error) {
	retries := p.dialRetries
	if retries <= 0 {
		retries = 1
	}
	tried := make(map[*rule.Forwarder]struct{}, retries)
	var lastErr error
	last := noForwarder
	start := time.Now()

	for i := 0; i < retries; i++ {
		d := p.nextExcluding(addr, tried)
		if d == nil {
			break
		}
		tried[d] = struct{}{}
		last = d

		if err := ctx.Err(); err != nil {
			return nil, last, err
		}
		c, err := dialForward(ctx, d, network, addr)
		if err == nil {
			p.dialOK.Add(1)
			if i > 0 {
				p.dialRetry.Add(1)
				xlog.Debugf("[pool] dial %s ok via %s after %d fail(s)", addr, d.Addr(), i)
			}
			if p.accessLog {
				xlog.Accessf("tcp %s via %s ok %dms tries=%d", addr, d.Addr(), time.Since(start).Milliseconds(), i+1)
			}
			return c, d, nil
		}
		lastErr = err
		p.dialFail.Add(1)
		xlog.Debugf("[pool] dial %s via %s failed (%d/%d): %v", addr, d.Addr(), i+1, retries, err)
	}

	if lastErr == nil {
		lastErr = errors.New("no available forwarder")
	}
	if p.accessLog {
		xlog.Accessf("tcp %s FAIL %dms tries=%d err=%v", addr, time.Since(start).Milliseconds(), len(tried), lastErr)
	}
	return nil, last, lastErr
}

func (p *HotPool) DialUDP(network, addr string) (net.PacketConn, proxy.UDPDialer, error) {
	retries := p.dialRetries
	if retries <= 0 {
		retries = 1
	}
	tried := make(map[*rule.Forwarder]struct{}, retries)
	var lastErr error
	last := noForwarder
	start := time.Now()

	for i := 0; i < retries; i++ {
		d := p.nextExcluding(addr, tried)
		if d == nil {
			break
		}
		tried[d] = struct{}{}
		last = d
		pc, err := d.DialUDP(network, addr)
		if err == nil {
			p.dialOK.Add(1)
			if p.accessLog {
				xlog.Accessf("udp %s via %s ok %dms", addr, d.Addr(), time.Since(start).Milliseconds())
			}
			return pc, d, nil
		}
		lastErr = err
		p.dialFail.Add(1)
	}
	if lastErr == nil {
		lastErr = errors.New("no available forwarder")
	}
	return nil, last, lastErr
}

func (p *HotPool) NextDialer(dstAddr string) proxy.Dialer {
	if d := p.nextExcluding(dstAddr, nil); d != nil {
		return d
	}
	if fwdrs := p.list(); len(fwdrs) > 0 {
		return fwdrs[0]
	}
	return nil
}

func (p *HotPool) Record(dialer proxy.Dialer, success bool) {
	if fw, ok := dialer.(*rule.Forwarder); ok {
		if !success {
			fw.IncFailures()
			return
		}
		fw.Enable()
	}
}

func (p *HotPool) nextExcluding(dstAddr string, tried map[*rule.Forwarder]struct{}) *rule.Forwarder {
	r := p.current.Load()
	cands := r.enabled()
	// Ordinary unpinned dials retain the last-resort fallback. /pick is strict.
	if len(cands) == 0 {
		cands = r.all
	}
	if len(tried) > 0 {
		rest := make([]*rule.Forwarder, 0, len(cands))
		for _, f := range cands {
			if _, ok := tried[f]; !ok {
				rest = append(rest, f)
			}
		}
		cands = rest
	}
	if len(cands) == 0 {
		return nil
	}
	if len(cands) == 1 {
		return cands[0]
	}

	switch strings.ToLower(p.strategy.Strategy) {
	case "ha":
		return cands[0]
	case "lha":
		return pickLHA(cands)
	case "random", "rand":
		return p.pickRandom(cands)
	case "wrr":
		return p.pickWRR(cands)
	case "dh":
		return pickDH(cands, dstAddr)
	default:
		i := atomic.AddUint32(&p.index, 1)
		return cands[int(i%uint32(len(cands)))]
	}
}

func pickLHA(list []*rule.Forwarder) *rule.Forwarder {
	best := list[0]
	bestLat := best.Latency()
	for _, f := range list[1:] {
		lat := f.Latency()
		if lat > 0 && (bestLat == 0 || lat < bestLat) {
			best = f
			bestLat = lat
		}
	}
	return best
}

func (p *HotPool) pickRandom(list []*rule.Forwarder) *rule.Forwarder {
	return list[rand.Intn(len(list))]
}

func (p *HotPool) pickWRR(list []*rule.Forwarder) *rule.Forwarder {
	p.wrrMu.Lock()
	defer p.wrrMu.Unlock()

	total := 0
	var best *rule.Forwarder
	bestCurr := -1 << 30
	for _, f := range list {
		w := latencyWeight(f.Latency())
		p.wrrCurr[f] += w
		total += w
		if p.wrrCurr[f] > bestCurr {
			bestCurr = p.wrrCurr[f]
			best = f
		}
	}
	if best == nil {
		return list[0]
	}
	p.wrrCurr[best] -= total
	return best
}

func latencyWeight(lat int64) int {
	if lat <= 0 {
		return 20
	}
	ms := lat / int64(time.Millisecond)
	if ms <= 0 {
		ms = 1
	}
	w := int(5000 / ms)
	if w < 2 {
		w = 2
	}
	if w > 100 {
		w = 100
	}
	return w
}

func pickDH(list []*rule.Forwarder, dstAddr string) *rule.Forwarder {
	host := dstAddr
	if h, _, err := net.SplitHostPort(dstAddr); err == nil {
		host = h
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(host))
	return list[int(h.Sum32()%uint32(len(list)))]
}

// Stats returns total/available/gen (compat).
func (p *HotPool) Stats() (total, available int, gen uint64) {
	r := p.current.Load()
	return len(r.all), len(r.enabled()), r.gen
}

// Snapshot returns full stats for HTTP /stats.
func (p *HotPool) Snapshot() StatsSnapshot {
	total, avail, gen := p.Stats()
	return StatsSnapshot{
		Generation:  gen,
		Total:       total,
		Available:   avail,
		Strategy:    p.strategy.Strategy,
		DialRetries: p.dialRetries,
		DialOK:      p.dialOK.Load(),
		DialFail:    p.dialFail.Load(),
		DialRetry:   p.dialRetry.Load(),
		UptimeSec:   int64(time.Since(p.started).Seconds()),
		AccessLog:   p.accessLog,
		CheckEvery:  p.strategy.CheckInterval,
	}
}

// Nodes returns every node with its health-check state.
func (p *HotPool) Nodes() []NodeStat {
	fwdrs := p.list()
	nodes := make([]NodeStat, 0, len(fwdrs))
	for _, f := range fwdrs {
		nodes = append(nodes, p.nodeStat(f))
	}
	return nodes
}

// --- health check ---

// Checker is the health check that -c configures, run over dial.
type Checker interface {
	Check(dial func(network, addr string) (net.Conn, error)) (time.Duration, error)
}

// Checker returns the pool's health check, or nil when -c disables it.
func (p *HotPool) Checker() Checker { return p.checker }

func newChecker(s rule.Strategy) (Checker, error) {
	check := s.Check
	if check == "" || check == "disable" {
		return nil, errors.New("disabled")
	}
	if !strings.Contains(check, "://") {
		check += "://"
	}
	u, err := url.Parse(check)
	if err != nil {
		return nil, err
	}
	timeout := time.Duration(s.CheckTimeout) * time.Second
	switch u.Scheme {
	case "http", "https":
		expect := "200"
		if params, _ := url.ParseQuery(u.Fragment); params.Get("expect") != "" {
			expect = params.Get("expect")
		}
		return &httpChecker{
			url:     u.Scheme + "://" + u.Host + u.RequestURI(),
			expect:  expect,
			timeout: timeout,
		}, nil
	case "tcp":
		addr := u.Host
		if addr == "" {
			addr = "1.1.1.1:443"
		}
		return &tcpChecker{addr: addr, timeout: timeout}, nil
	default:
		return nil, errors.New("unknown check scheme: " + u.Scheme)
	}
}

type httpChecker struct {
	url     string
	expect  string
	timeout time.Duration
}

func (c *httpChecker) Check(dial func(network, addr string) (net.Conn, error)) (time.Duration, error) {
	return c.check(context.Background(), dial)
}

func (c *httpChecker) check(ctx context.Context, dial func(string, string) (net.Conn, error)) (time.Duration, error) {
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return 0, err
	}
	transport := &http.Transport{
		DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
			return dial(network, addr)
		},
		DisableKeepAlives: true,
	}
	client := &http.Client{Transport: transport, Timeout: c.timeout}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	code := strconvItoa(resp.StatusCode)
	if c.expect != "" && !strings.Contains(code, c.expect) && !strings.Contains(resp.Status, c.expect) {
		return 0, errors.New("unexpected status: " + resp.Status)
	}
	return time.Since(start), nil
}

type tcpChecker struct {
	addr    string
	timeout time.Duration
}

func (c *tcpChecker) Check(dial func(network, addr string) (net.Conn, error)) (time.Duration, error) {
	start := time.Now()
	// The caller cancels the handshake on timeout. A legacy dialer may still
	// finish late, so close its result in the worker, even after Check returns.
	result := make(chan error, 1)
	go func() {
		conn, err := dial("tcp", c.addr)
		if conn != nil {
			conn.Close()
		}
		result <- err
	}()
	timer := time.NewTimer(c.timeout)
	defer timer.Stop()
	select {
	case <-timer.C:
		return 0, context.DeadlineExceeded
	case err := <-result:
		if err != nil {
			return 0, err
		}
		return time.Since(start), nil
	}
}

// Probe ties the lifetime of in-flight dials to the check, including HTTP
// transports that detach their dialing goroutine from the request context.
func (p *HotPool) Probe(parent context.Context, dial func(context.Context, string, string) (net.Conn, error)) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(parent, time.Duration(p.strategy.CheckTimeout)*time.Second)
	defer cancel()
	call := func(network, addr string) (net.Conn, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return dial(ctx, network, addr)
	}
	if p.checker == nil {
		return 0, errors.New("health checks disabled")
	}
	if c, ok := p.checker.(*httpChecker); ok {
		return c.check(ctx, call)
	}
	return p.checker.Check(call)
}

// Only stable categories go into /stats. Never expose raw transport errors,
// which can include private probe URLs or upstream credentials.
func checkFailure(err error) string {
	var dns *net.DNSError
	var n net.Error
	msg := strings.ToLower(err.Error())
	switch {
	case errors.As(err, &dns):
		return "dns"
	case strings.Contains(msg, "unreachable"), strings.Contains(msg, "no route to host"):
		return "unreachable"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &n) && n.Timeout(), strings.Contains(msg, "timeout"):
		return "timeout"
	case strings.Contains(msg, "unexpected status:"):
		return "http_status"
	case strings.Contains(msg, "authentication error"):
		return "authentication"
	case strings.Contains(msg, "certificate"):
		return "certificate"
	default:
		return "connection"
	}
}

// Failed nodes get a quick second chance. Even a prolonged outage never
// delays recovery checks beyond the normal interval or ten minutes.
func recoveryDelay(interval time.Duration, failures int) time.Duration {
	limit := min(interval, 10*time.Minute)
	delay := min(30*time.Second, limit)
	for i := 1; i < failures && delay < limit; i++ {
		delay = min(limit, delay*2)
	}
	return delay
}

func (p *HotPool) checkLoop(ctx context.Context, fw *rule.Forwarder, info *nodeInfo) {
	interval := time.Duration(p.strategy.CheckInterval) * time.Second
	timer := time.NewTimer(0)
	defer timer.Stop()
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if p.strategy.CheckDisabledOnly && fw.Enabled() {
			timer.Reset(interval)
			continue
		}
		elapsed, err := p.Probe(ctx, func(probe context.Context, network, addr string) (net.Conn, error) {
			return dialForward(probe, fw, network, addr)
		})
		if ctx.Err() != nil {
			return // a Swap retired the node during the check
		}
		if err != nil {
			xlog.Debugf("[节点检测] %s 失败: %v", fw.Addr(), err)
			reason := checkFailure(err)
			info.checkError.Store(&reason)
			fw.Disable()
			if d, ok := fw.Dialer.(interface{ RetireSession() error }); ok {
				_ = d.RetireSession()
			}
			failures = min(6, failures+1)
			timer.Reset(recoveryDelay(interval, failures))
			continue
		}
		failures = 0
		info.checkError.Store(nil)
		samples := p.strategy.CheckLatencySamples
		if samples <= 1 {
			fw.SetLatency(int64(elapsed))
		} else {
			last := fw.Latency()
			if last <= 0 {
				fw.SetLatency(int64(elapsed))
			} else {
				fw.SetLatency((last*(int64(samples)-1) + int64(elapsed)) / int64(samples))
			}
		}
		xlog.Debugf("[节点检测] %s 成功 延迟=%dms", fw.Addr(), elapsed.Milliseconds())
		fw.Enable()
		timer.Reset(interval)
	}
}

func validateForwarderChain(chain string) error {
	for i, hop := range strings.Split(chain, ",") {
		u, err := url.Parse(strings.TrimSpace(hop))
		if err != nil {
			return err
		}
		// Only later hops may intentionally omit their upstream endpoint.
		if i == 0 && u.Hostname() == "" && u.Scheme != "direct" {
			return errors.New("missing upstream host")
		}
		if strings.EqualFold(u.Scheme, "ss") && u.User != nil {
			pass, _ := u.User.Password()
			if _, err := sscipher.PickCipher(u.User.Username(), nil, pass); err != nil {
				return err
			}
		}
	}
	return nil
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
