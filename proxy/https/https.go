// Package https provides HTTP CONNECT over verified TLS to an upstream proxy.
package https

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/nadoo/glider/proxy"
)

func init() { proxy.RegisterDialer("https", newDialer) }

type dialer struct {
	upstream proxy.Dialer
	addr     string
	config   *tls.Config
	auth     string
}

func newDialer(raw string, upstream proxy.Dialer) (proxy.Dialer, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Scheme != "https" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("invalid HTTPS proxy endpoint")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	sni := u.Query().Get("sni")
	if sni == "" {
		sni = u.Query().Get("serverName")
	}
	if sni == "" {
		sni = u.Hostname()
	}
	d := &dialer{
		upstream: upstream,
		addr:     net.JoinHostPort(u.Hostname(), port),
		config:   &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}},
	}
	if u.User != nil {
		pass, _ := u.User.Password()
		d.auth = "Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pass))
	}
	return d, nil
}

func (d *dialer) Addr() string { return d.addr }

func (d *dialer) DialUDP(string, string) (net.PacketConn, error) { return nil, proxy.ErrNotSupported }

// Keep bytes buffered past the CONNECT response, including server-first protocols.
type tunnel struct {
	net.Conn
	reader *bufio.Reader
}

func (c *tunnel) Read(p []byte) (int, error) { return c.reader.Read(p) }

func (d *dialer) Dial(network, target string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, proxy.ErrNotSupported
	}
	if _, _, err := net.SplitHostPort(target); err != nil || strings.ContainsAny(target, " \t\r\n") {
		return nil, errors.New("invalid CONNECT destination")
	}
	raw, err := d.upstream.Dial("tcp", d.addr)
	if err != nil {
		return nil, err
	}
	connected := false
	defer func() {
		if !connected {
			raw.Close()
		}
	}()
	if err = raw.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return nil, err
	}
	conn := tls.Client(raw, d.config)
	// Never send proxy credentials before validating the peer. There is no plaintext fallback.
	if err = conn.Handshake(); err != nil {
		return nil, fmt.Errorf("HTTPS proxy TLS: %w", err)
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Host: target}, Host: target, Header: make(http.Header)}
	if d.auth != "" {
		req.Header.Set("Proxy-Authorization", d.auth)
	}
	if err = req.Write(conn); err != nil {
		return nil, err
	}
	limit := &io.LimitedReader{R: conn, N: 64 << 10}
	reader := bufio.NewReader(limit)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		return nil, errors.New("invalid HTTPS proxy response")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTPS proxy CONNECT returned %d", resp.StatusCode)
	}
	limit.N = 1<<63 - 1
	if err = conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	connected = true
	return &tunnel{Conn: conn, reader: reader}, nil
}
