package local

import (
	"errors"
	"io"
	"net"
	"strings"

	"github.com/nadoo/glider/pkg/log"
	"github.com/nadoo/glider/pkg/pool"
	"github.com/nadoo/glider/pkg/socks"
	"github.com/nadoo/glider/proxy"

	spool "github.com/datehoer/subpool/pool"
)

func serveSOCKS5(addr string, a auth, hot *spool.HotPool) {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("[socks5] failed to listen on %s: %v", addr, err)
		return
	}
	log.F("[socks5] listening TCP on %s", addr)
	for {
		c, err := l.Accept()
		if err != nil {
			log.F("[socks5] failed to accept: %v", err)
			continue
		}
		go serveSOCKS5Conn(c, a, hot)
	}
}

func serveSOCKS5Conn(c net.Conn, a auth, hot *spool.HotPool) {
	defer c.Close()
	tgt, pin, err := socksHandshake(c, a)
	if err != nil {
		if err == socks.Errors[9] {
			buf := make([]byte, 1)
			for {
				_, err := c.Read(buf)
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
		}
		log.F("[socks5] failed in handshake with %s: %v", c.RemoteAddr(), err)
		return
	}
	rc, dialer, err := hot.DialWithPin("tcp", tgt.String(), pin)
	if err != nil {
		writeSOCKSReply(c, 1)
		log.F("[socks5] %s <-> %s via %s, error in dial: %v", c.RemoteAddr(), tgt, dialer.Addr(), err)
		return
	}
	defer rc.Close()
	if err := writeSOCKSReply(c, 0); err != nil {
		return
	}
	log.F("[socks5] %s <-> %s via %s pin=%s", c.RemoteAddr(), tgt, dialer.Addr(), pin)
	if err = proxy.Relay(c, rc); err != nil {
		log.F("[socks5] %s <-> %s via %s, relay error: %v", c.RemoteAddr(), tgt, dialer.Addr(), err)
		if !strings.Contains(err.Error(), "use of closed") {
			hot.Record(dialer, false)
		}
	}
}

func writeSOCKSReply(c net.Conn, code byte) error {
	_, err := c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

func socksHandshake(c net.Conn, a auth) (socks.Addr, string, error) {
	buf := pool.GetBuffer(socks.MaxAddrLen)
	defer pool.PutBuffer(buf)
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return nil, "", err
	}
	nmethods := buf[1]
	if _, err := io.ReadFull(c, buf[:nmethods]); err != nil {
		return nil, "", err
	}
	pin := ""
	if a.user != "" && a.pass != "" {
		if _, err := c.Write([]byte{5, socks.AuthPassword}); err != nil {
			return nil, "", err
		}
		if _, err := io.ReadFull(c, buf[:2]); err != nil {
			return nil, "", err
		}
		userLen := int(buf[1])
		if userLen <= 0 {
			c.Write([]byte{1, 1})
			return nil, "", errors.New("auth failed: username")
		}
		if _, err := io.ReadFull(c, buf[:userLen]); err != nil {
			return nil, "", err
		}
		user := string(buf[:userLen])
		if _, err := io.ReadFull(c, buf[:1]); err != nil {
			return nil, "", err
		}
		passLen := int(buf[0])
		if passLen <= 0 {
			c.Write([]byte{1, 1})
			return nil, "", errors.New("auth failed: password")
		}
		if _, err := io.ReadFull(c, buf[:passLen]); err != nil {
			return nil, "", err
		}
		pass := string(buf[:passLen])
		var ok bool
		pin, ok = checkAuth(user, pass, a)
		if !ok {
			c.Write([]byte{1, 1})
			return nil, "", errors.New("auth failed")
		}
		if _, err := c.Write([]byte{1, 0}); err != nil {
			return nil, "", err
		}
	} else if _, err := c.Write([]byte{5, socks.AuthNone}); err != nil {
		return nil, "", err
	}
	if _, err := io.ReadFull(c, buf[:3]); err != nil {
		return nil, "", err
	}
	cmd := buf[1]
	addr, err := socks.ReadAddr(c)
	if err != nil {
		return nil, "", err
	}
	switch cmd {
	case socks.CmdConnect:
		// The caller replies only after DialWithPin has succeeded.
	case socks.CmdUDPAssociate:
		listenAddr := socks.ParseAddr(c.LocalAddr().String())
		if listenAddr == nil {
			listenAddr = socks.ParseAddr("127.0.0.1:0")
		}
		_, err = c.Write(append([]byte{5, 0, 0}, listenAddr...))
		if err != nil {
			return nil, "", socks.Errors[7]
		}
		err = socks.Errors[9]
	default:
		writeSOCKSReply(c, 7)
		return nil, "", socks.Errors[7]
	}
	return addr, pin, err
}
