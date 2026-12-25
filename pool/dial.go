package pool

import (
	"context"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/nadoo/glider/proxy"
	"github.com/nadoo/glider/rule"
)

type contextDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

// A glider Dial includes the proxy handshake. Its direct dial timeout only
// covers TCP establishment. Give each concurrent handshake its own bottom
// dialer so cancellation can close the raw socket while a protocol is reading it.
type handshake struct {
	proxy.Dialer // direct fallback for bound interfaces
	ctx          context.Context
	timeout      time.Duration
	bound        bool
	raw          net.Conn
	stop         func() bool
	chain        proxy.Dialer
}

func (h *handshake) Dial(network, addr string) (net.Conn, error) {
	var c net.Conn
	var err error
	if h.bound {
		c, err = h.Dialer.Dial(network, addr)
	} else {
		d := net.Dialer{Timeout: h.timeout}
		c, err = d.DialContext(h.ctx, network, addr)
	}
	if err != nil {
		return nil, err
	}
	h.raw = c
	h.stop = context.AfterFunc(h.ctx, func() { c.Close() })
	return c, nil
}

// Keep the registered dialer for UDP. Stateless TCP protocol stacks may be
// reused once Dial returns, just like the original shared glider dialer.
type tcpStack struct {
	proxy.Dialer
	hops                                        []string
	iface                                       string
	dialTimeout, handshakeTimeout, relayTimeout time.Duration
	idle                                        sync.Pool
}

func boundTCP(f *rule.Forwarder, s rule.Strategy) {
	if _, ok := f.Dialer.(contextDialer); ok {
		return
	}
	chain, opts, _ := strings.Cut(f.URL(), "#")
	hops := strings.Split(chain, ",")
	for _, hop := range hops {
		scheme, _, _ := strings.Cut(hop, "://")
		switch strings.ToLower(scheme) {
		case "trojan", "ss", "ssr", "ss2022", "tls", "vmess", "vless", "ws", "wss", "simple-obfs", "http", "https", "socks5", "reality":
		default:
			return // custom or stateful dialers own their lifecycle
		}
	}
	iface := s.IntFace
	if q, _ := url.ParseQuery(opts); q.Get("interface") != "" {
		iface = q.Get("interface")
	}
	f.Dialer = &tcpStack{
		Dialer: f.Dialer, hops: hops, iface: iface,
		dialTimeout:      time.Duration(s.DialTimeout) * time.Second,
		handshakeTimeout: max(10*time.Second, time.Duration(s.DialTimeout)*time.Second),
		relayTimeout:     time.Duration(s.RelayTimeout) * time.Second,
	}
}

func (s *tcpStack) newHandshake() (*handshake, error) {
	direct, err := proxy.NewDirect(s.iface, s.dialTimeout, 0)
	if err != nil {
		return nil, err
	}
	h := &handshake{Dialer: direct, bound: s.iface != "", timeout: s.dialTimeout}
	var d proxy.Dialer = h
	for _, hop := range s.hops {
		d, err = proxy.DialerFromURL(hop, d)
		if err != nil {
			return nil, err
		}
	}
	h.chain = d
	return h, nil
}

func (s *tcpStack) Dial(network, addr string) (net.Conn, error) {
	return s.DialContext(context.Background(), network, addr)
}

func (s *tcpStack) DialContext(parent context.Context, network, addr string) (net.Conn, error) {
	ctx := parent
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(parent, s.handshakeTimeout)
		defer cancel()
	}
	h, _ := s.idle.Get().(*handshake)
	if h == nil {
		var err error
		h, err = s.newHandshake()
		if err != nil {
			return nil, err
		}
	}
	h.ctx = ctx
	c, err := h.chain.Dial(network, addr)
	if h.stop != nil {
		h.stop()
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		if h.raw != nil {
			h.raw.Close()
		}
		if c != nil {
			c.Close()
		}
		c = nil
	} else if s.relayTimeout > 0 {
		c.SetDeadline(time.Now().Add(s.relayTimeout))
	}
	h.ctx, h.raw, h.stop = nil, nil, nil
	s.idle.Put(h)
	return c, err
}

func dialForward(ctx context.Context, fw *rule.Forwarder, network, addr string) (net.Conn, error) {
	if d, ok := fw.Dialer.(contextDialer); ok {
		c, err := d.DialContext(ctx, network, addr)
		if err != nil {
			fw.IncFailures()
		}
		return c, err
	}
	return fw.Dial(network, addr)
}
