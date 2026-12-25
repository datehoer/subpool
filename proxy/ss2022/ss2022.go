// Package ss2022 registers a Shadowsocks 2022 (SIP022) TCP dialer for glider.
package ss2022

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/nadoo/glider/proxy"
	shadowsocks "github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	M "github.com/sagernet/sing/common/metadata"
)

func init() { proxy.RegisterDialer("ss2022", newDialer) }

// IsSupportedMethod reports whether method is a supported Shadowsocks 2022 cipher.
func IsSupportedMethod(method string) bool {
	m := strings.ToLower(strings.TrimSpace(method))
	for _, name := range shadowaead_2022.List {
		if m == name {
			return true
		}
	}
	return false
}

// Validate checks that method and password (single or colon-separated EIH PSK) are valid for SS2022.
func Validate(method, password string) error {
	m := strings.ToLower(strings.TrimSpace(method))
	if !IsSupportedMethod(m) {
		return fmt.Errorf("unsupported ss2022 cipher %q", method)
	}
	if _, err := shadowaead_2022.NewWithPassword(m, password, nil); err != nil {
		return fmt.Errorf("invalid ss2022 credentials for %q: %w", m, err)
	}
	return nil
}

type dialer struct {
	upstream proxy.Dialer
	addr     string
	method   shadowsocks.Method
}

func newDialer(raw string, upstream proxy.Dialer) (proxy.Dialer, error) {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "ss2022") || u.User == nil {
		return nil, errors.New("invalid ss2022 proxy URL")
	}
	method := strings.ToLower(strings.TrimSpace(u.User.Username()))
	if !IsSupportedMethod(method) {
		return nil, fmt.Errorf("unsupported ss2022 cipher %q", method)
	}
	pass, ok := u.User.Password()
	if !ok || pass == "" {
		return nil, errors.New("ss2022 missing password")
	}
	m, err := shadowaead_2022.NewWithPassword(method, pass, nil)
	if err != nil {
		return nil, fmt.Errorf("ss2022 cipher init: %w", err)
	}
	return &dialer{
		upstream: upstream,
		addr:     u.Host, // may be empty when chained after a transport dialer such as simple-obfs
		method:   m,
	}, nil
}

func (d *dialer) Addr() string { return d.addr }

func (d *dialer) DialUDP(string, string) (net.PacketConn, error) { return nil, proxy.ErrNotSupported }

func (d *dialer) Dial(network, target string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, proxy.ErrNotSupported
	}
	dst := M.ParseSocksaddr(target)
	if !dst.IsValid() || dst.Port == 0 {
		return nil, fmt.Errorf("invalid ss2022 target %q", target)
	}
	raw, err := d.upstream.Dial("tcp", d.addr)
	if err != nil {
		return nil, err
	}
	// Send the destination now. Server-first protocols can read a greeting
	// before the client has written any application data.
	conn, err := d.method.DialConn(raw, dst)
	if err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}
