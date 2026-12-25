package pool

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	_ "github.com/nadoo/glider/proxy/http"
	_ "github.com/nadoo/glider/proxy/trojan"
	"github.com/nadoo/glider/rule"
)

func TestProbeInterruptsStalledHandshake(t *testing.T) {
	for _, check := range []string{"tcp://example.test:80", "http://example.test/"} {
		t.Run(check, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			l.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
			p := New(rule.Strategy{Check: check, CheckTimeout: 1, CheckInterval: 600})
			defer p.Close()
			if err := p.Swap([]string{"trojan://example@" + l.Addr().String()}); err != nil {
				t.Fatal(err)
			}
			peer, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			peer.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := io.Copy(io.Discard, peer)
			if n == 0 || err != nil {
				t.Fatalf("expected handshake followed by socket closure, got %d bytes, %v", n, err)
			}
		})
	}
}

func TestProbeCancellationAndActiveTunnel(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	p := New(rule.Strategy{Check: "disable", CheckTimeout: 1})
	defer p.Close()
	if err := p.Swap([]string{"http://" + l.Addr().String()}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		br := bufio.NewReader(c)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				done <- err
				return
			}
			if strings.TrimSpace(line) == "" {
				break
			}
		}
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			done <- err
			return
		}
		_, err = io.CopyN(c, br, 2)
		done <- err
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	conn, _, err := p.DialContext(ctx, "tcp", "example.test:80")
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	time.Sleep(1100 * time.Millisecond)
	if _, err = io.WriteString(conn, "ok"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err = io.ReadFull(conn, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("tunnel closed after setup: %v", err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

func TestTCPCheckerClosesLateDial(t *testing.T) {
	late := make(chan struct{})
	c, s := net.Pipe()
	defer s.Close()
	checker := tcpChecker{timeout: 30 * time.Millisecond}
	_, err := checker.Check(func(string, string) (net.Conn, error) {
		<-late
		return c, nil
	})
	close(late)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	s.SetReadDeadline(time.Now().Add(time.Second))
	if _, err = s.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("late dial leaked: %v", err)
	}
}

func TestCheckErrorClearsOnRecovery(t *testing.T) {
	p := New(rule.Strategy{Check: "disable", CheckInterval: 1})
	probe := &switchChecker{result: make(chan error, 2)}
	p.checker = probe
	defer p.Close()
	probe.result <- errors.New("network is unreachable: private test detail")
	if err := p.Swap([]string{"pin-test://example"}); err != nil {
		t.Fatal(err)
	}
	verify := func(want string, up bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			node := p.Nodes()[0]
			if node.CheckError == want && node.Enabled == up {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("unexpected health or error category")
	}
	verify("unreachable", false)
	probe.result <- nil
	verify("", true)
}

type switchChecker struct{ result chan error }

func (c *switchChecker) Check(func(string, string) (net.Conn, error)) (time.Duration, error) {
	select {
	case err := <-c.result:
		return time.Millisecond, err
	case <-time.After(2 * time.Second):
		return 0, context.DeadlineExceeded
	}
}
