package hy2

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/hysteria/core/v2/client"
)

type fakeClient struct {
	client.Client
	closes atomic.Int32
}

func (c *fakeClient) Close() error { c.closes.Add(1); return nil }

func TestRetireSessionDrainsStreams(t *testing.T) {
	old, next := &fakeClient{}, &fakeClient{}
	first := &session{Client: old, streams: 1}
	h := &Hy2{sess: first}
	a, b := net.Pipe()
	defer b.Close()
	stream := &stream{Conn: a, h: h, s: first}
	if err := h.RetireSession(); err != nil {
		t.Fatal(err)
	}
	if h.sess != nil || old.closes.Load() != 0 {
		t.Fatal("active stream cut or stale session still selected")
	}
	h.sess = &session{Client: next}
	stream.Close()
	stream.Close()
	if old.closes.Load() != 1 || next.closes.Load() != 0 {
		t.Fatal("incorrect stream ownership")
	}
	h.Close()
	if next.closes.Load() != 1 {
		t.Fatal("idle session leaked")
	}
}

func TestCanceledHandshakeReleasesUDP(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	d, err := NewDialer("hy2://test@"+listener.LocalAddr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	h := d.(*Hy2)
	defer h.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := h.DialContext(ctx, "tcp", "example.test:80"); result <- err }()
	listener.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err = listener.ReadFrom(make([]byte, 2048)); err != nil {
		t.Fatal(err)
	}
	canceled, stop := context.WithCancel(context.Background())
	stop()
	if _, err = h.acquire(canceled); !errors.Is(err, context.Canceled) {
		t.Fatal("wait for session did not cancel")
	}
	cancel()
	select {
	case err = <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("QUIC setup survived cancellation")
	}
}

func TestResolveUDP(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:443", "[::1]:443"} {
		a, err := resolveUDP(context.Background(), addr)
		if err != nil || a.String() != addr {
			t.Fatal(a, err)
		}
	}
}
