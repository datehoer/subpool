// Package hy2 registers a Hysteria2 dialer for glider.
//
// glider (latest included) has no built-in hysteria2. This package wraps
// github.com/apernet/hysteria/core/v2 as a glider proxy.Dialer.
//
// URL schemes:
//
//	hy2://password@host:port?sni=SNI&skipVerify=true
//	hysteria2://password@host:port?sni=SNI&insecure=1&obfs=salamander&obfsPassword=xxx
package hy2

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
	"github.com/nadoo/glider/proxy"

	"github.com/datehoer/subpool/pkg/xlog"
)

func init() {
	proxy.RegisterDialer("hy2", NewDialer)
	proxy.RegisterDialer("hysteria2", NewDialer)
	proxy.AddUsage("hy2", `
Hysteria2 client scheme:
  hy2://password@host:port[?sni=SNI][&skipVerify=true][&insecure=1][&obfs=salamander][&obfsPassword=xxx]
  hysteria2://password@host:port[?sni=SNI][&skipVerify=true]
`)
}

// Hy2 is a Hysteria2 forward dialer.
type Hy2 struct {
	dialer proxy.Dialer

	addr       string // host:port
	auth       string
	serverName string
	insecure   bool
	obfsType   string
	obfsPass   string
	up, down   uint64 // bytes/sec, 0 = default BBR

	connecting    chan struct{} // cancellable wait for connection setup
	cancelConnect context.CancelFunc
	mu            sync.Mutex // guards sess, closed and the sessions' stream counts
	sess          *session   // where new streams open
	closed        bool
}

// session is one QUIC connection. Once it's replaced or the dialer is closed, it stays open until
// its last stream closes, so retiring a node doesn't cut the connections still running through it.
type session struct {
	client.Client
	streams int
}

var errClosed = errors.New("[hy2] dialer closed")

// NewDialer creates a hy2 dialer from URL.
func NewDialer(s string, d proxy.Dialer) (proxy.Dialer, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("[hy2] parse url: %w", err)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("[hy2] host required")
	}

	port := u.Port()
	if port == "" {
		port = "443"
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return nil, errors.New("[hy2] invalid port")
	}
	host := net.JoinHostPort(u.Hostname(), port)

	pass := ""
	if u.User != nil {
		pass = u.User.Username()
		if p, ok := u.User.Password(); ok && p != "" {
			pass = u.User.Username() + ":" + p
		}
	}
	q := u.Query()
	if pass == "" {
		pass = first(q.Get("auth"), q.Get("password"))
	}
	if pass == "" {
		return nil, fmt.Errorf("[hy2] password required")
	}

	sni := first(q.Get("sni"), q.Get("serverName"), q.Get("peer"), u.Hostname())
	insecure := truthy(q.Get("skipVerify")) ||
		truthy(q.Get("insecure")) ||
		truthy(q.Get("skip-cert-verify"))

	obfs := q.Get("obfs")
	if obfs != "" && !strings.EqualFold(obfs, "none") && !strings.EqualFold(obfs, "salamander") {
		return nil, fmt.Errorf("[hy2] unsupported obfs: %s", obfs)
	}

	obfsPass := first(q.Get("obfsPassword"), q.Get("obfs-password"), q.Get("obfs_password"))
	if strings.EqualFold(obfs, "salamander") && obfsPass == "" {
		return nil, errors.New("[hy2] salamander obfs requires obfsPassword")
	}
	return &Hy2{
		connecting: make(chan struct{}, 1),
		dialer:     d,
		addr:       host,
		auth:       pass,
		serverName: sni,
		insecure:   insecure,
		obfsType:   obfs,
		obfsPass:   obfsPass,
		up:         parseBandwidth(q.Get("up")),
		down:       parseBandwidth(q.Get("down")),
	}, nil
}

// Addr implements proxy.Dialer.
func (h *Hy2) Addr() string {
	if h.addr == "" && h.dialer != nil {
		return h.dialer.Addr()
	}
	return h.addr
}

// Dial opens a TCP stream to addr via Hysteria2.
func (h *Hy2) Dial(network, addr string) (net.Conn, error) {
	return h.DialContext(context.Background(), network, addr)
}

func (h *Hy2) DialContext(parent context.Context, network, addr string) (net.Conn, error) {
	ctx := parent
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
	}
	if network != "" && !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("[hy2] network %s not supported", network)
	}
	for i := 0; ; i++ {
		s, err := h.acquire(ctx)
		if err != nil {
			return nil, err
		}
		conn, err := s.TCP(addr)
		if err == nil {
			if ctx.Err() != nil {
				conn.Close()
				h.release(s, false)
				return nil, ctx.Err()
			}
			return &stream{Conn: conn, h: h, s: s}, nil
		}
		h.release(s, true)
		if i == 1 {
			return nil, fmt.Errorf("[hy2] open stream: %w", err)
		}
	}
}

// DialUDP is not supported yet (session model differs from net.PacketConn).
func (h *Hy2) DialUDP(network, addr string) (net.PacketConn, error) {
	return nil, proxy.ErrNotSupported
}

// Close stops new dials. The QUIC connection closes once its last stream does.
func (h *Hy2) Close() error {
	h.mu.Lock()
	h.closed = true
	if h.cancelConnect != nil {
		h.cancelConnect()
	}
	h.mu.Unlock()
	return h.RetireSession()
}

// With FastOpen, opening a stream can succeed even when its first read
// fails. A failed probe must allow the next check to start a new QUIC session.
// Existing streams keep their references and drain normally.
func (h *Hy2) RetireSession() error {
	h.mu.Lock()
	s := h.sess
	h.sess = nil
	idle := s != nil && s.streams == 0
	h.mu.Unlock()
	if idle {
		return s.Close()
	}
	return nil
}

func (h *Hy2) acquire(ctx context.Context) (*session, error) {
	select {
	case h.connecting <- struct{}{}:
		defer func() { <-h.connecting }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, errClosed
	}
	if s := h.sess; s != nil {
		s.streams++
		h.mu.Unlock()
		return s, nil
	}
	dialCtx, cancel := context.WithCancel(ctx)
	h.cancelConnect = cancel
	h.mu.Unlock()
	c, err := h.connectLocked(dialCtx)
	cancel()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cancelConnect = nil
	if err != nil {
		return nil, err
	}
	if h.closed || ctx.Err() != nil {
		_ = c.Close()
		if h.closed {
			return nil, errClosed
		}
		return nil, ctx.Err()
	}
	h.sess = &session{Client: c, streams: 1}
	return h.sess, nil
}

// release ends a stream on s. broken retires s: the stream failed, so its connection is gone. A
// retired session closes with its last stream.
func (h *Hy2) release(s *session, broken bool) {
	h.mu.Lock()
	if broken && h.sess == s {
		h.sess = nil
	}
	s.streams--
	retire := s.streams == 0 && h.sess != s
	h.mu.Unlock()
	if retire {
		_ = s.Close()
	}
}

// stream releases its session when closed.
type stream struct {
	net.Conn
	h    *Hy2
	s    *session
	once sync.Once
}

func (c *stream) Close() error {
	var err error
	c.once.Do(func() { err = c.Conn.Close(); c.h.release(c.s, false) })
	return err
}

func (h *Hy2) connectLocked(ctx context.Context) (client.Client, error) {
	udpAddr, err := resolveUDP(ctx, h.addr)
	if err != nil {
		return nil, fmt.Errorf("[hy2] resolve %s: %w", h.addr, err)
	}

	cfg := &client.Config{
		ServerAddr: udpAddr,
		Auth:       h.auth,
		TLSConfig: client.TLSConfig{
			ServerName:         h.serverName,
			InsecureSkipVerify: h.insecure,
		},
		BandwidthConfig: client.BandwidthConfig{
			MaxTx: h.up,
			MaxRx: h.down,
		},
		FastOpen: true,
	}

	if strings.EqualFold(h.obfsType, "salamander") {
		cfg.ConnFactory = newSalamanderConnFactory(h.obfsPass)
	}

	// The SDK exposes a packet factory instead of a context. Closing that
	// socket interrupts both QUIC setup and authentication. Detach the hook
	// before handing a shared session to stream owners.
	factory := &setupFactory{ctx: ctx, base: cfg.ConnFactory}
	cfg.ConnFactory = factory
	c, info, err := client.NewClient(cfg)
	if factory.stop != nil {
		factory.stop()
	}
	factory.ctx = nil
	factory.stop = nil
	if ctx.Err() != nil {
		if c != nil {
			c.Close()
		}
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, fmt.Errorf("[hy2] connect %s: %w", h.addr, err)
	}
	xlog.Debugf("[hy2] connected %s sni=%s udp=%v", h.addr, h.serverName, info != nil && info.UDPEnabled)
	return c, nil
}

func first(ss ...string) string {
	for _, s := range ss {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func truthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// parseBandwidth accepts "100 Mbps", "100Mbps", "100" (treated as Mbps if small), or raw bps-ish numbers.
// Returns bytes/sec as hysteria expects.
func parseBandwidth(s string) uint64 {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return 0
	}
	s = strings.ReplaceAll(s, " ", "")
	mult := float64(1)
	switch {
	case strings.HasSuffix(s, "gbps"):
		mult = 1e9 / 8
		s = strings.TrimSuffix(s, "gbps")
	case strings.HasSuffix(s, "mbps"):
		mult = 1e6 / 8
		s = strings.TrimSuffix(s, "mbps")
	case strings.HasSuffix(s, "kbps"):
		mult = 1e3 / 8
		s = strings.TrimSuffix(s, "kbps")
	case strings.HasSuffix(s, "g"):
		mult = 1e9 / 8
		s = strings.TrimSuffix(s, "g")
	case strings.HasSuffix(s, "m"):
		mult = 1e6 / 8
		s = strings.TrimSuffix(s, "m")
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f <= 0 {
		return 0
	}
	return uint64(f * mult)
}
