package local

import (
	"net"
	"net/url"

	"github.com/nadoo/glider/pkg/log"
	"github.com/nadoo/glider/proxy"
	"github.com/nadoo/glider/proxy/socks5"

	"github.com/datehoer/subpool/pkg/redact"
	"github.com/datehoer/subpool/pkg/xlog"
	"github.com/datehoer/subpool/pool"
)

const (
	HeaderPin  = "X-Subpool-Pin"
	HeaderNode = "X-Subpool-Node"
	HeaderAddr = "X-Subpool-Addr"
	WhoamiHost = "whoami.subpool"
)

type auth struct {
	user string
	pass string
}

func parseListen(listen string) (scheme, addr string, a auth, err error) {
	if !hasScheme(listen) {
		listen = "mixed://" + listen
	}
	u, err := url.Parse(listen)
	if err != nil {
		return "", "", auth{}, err
	}
	pass, _ := u.User.Password()
	return u.Scheme, u.Host, auth{user: u.User.Username(), pass: pass}, nil
}

func hasScheme(s string) bool {
	i := 0
	for i < len(s) && s[i] != ':' && s[i] != '/' {
		i++
	}
	return i > 0 && i < len(s) && s[i] == ':'
}

// ListenAndServe starts the local proxy. http/socks5/mixed understand pin headers and user+key auth.
func ListenAndServe(listen string, hot *pool.HotPool) error {
	scheme, addr, a, err := parseListen(listen)
	if err != nil {
		return err
	}
	switch scheme {
	case "http":
		go serveHTTP(addr, a, hot)
	case "socks5":
		go serveSOCKS5(addr, a, hot)
	case "mixed":
		if s5, err := socks5.NewSocks5(listen, nil, hot); err == nil {
			go s5.ListenAndServeUDP()
		}
		go serveMixed(addr, a, hot)
	default:
		local, err := proxy.ServerFromURL(listen, hot)
		if err != nil {
			return err
		}
		go local.ListenAndServe()
	}
	xlog.Infof("[listen] %s", redact.URL(listen))
	return nil
}

func serveMixed(addr string, a auth, hot *pool.HotPool) {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("[mixed] failed to listen on %s: %v", addr, err)
		return
	}
	log.F("[mixed] http & socks5 server listening TCP on %s", addr)
	for {
		c, err := l.Accept()
		if err != nil {
			log.F("[mixed] failed to accept: %v", err)
			continue
		}
		go func(c net.Conn) {
			conn := proxy.NewConn(c)
			if head, err := conn.Peek(1); err == nil && head[0] == socks5.Version {
				serveSOCKS5Conn(conn, a, hot)
				return
			}
			serveHTTPConn(conn, a, hot)
		}(c)
	}
}

// splitPinUser returns (baseUser, pin). "user+abc" with want "user" -> pin abc.
func splitPinUser(gotUser, wantUser string) (user, pin string) {
	if wantUser == "" {
		return gotUser, ""
	}
	if gotUser == wantUser {
		return gotUser, ""
	}
	prefix := wantUser + "+"
	if len(gotUser) > len(prefix) && gotUser[:len(prefix)] == prefix {
		return wantUser, gotUser[len(prefix):]
	}
	return gotUser, ""
}

func checkAuth(gotUser, gotPass string, a auth) (pin string, ok bool) {
	user, pin := splitPinUser(gotUser, a.user)
	if a.user == "" && a.pass == "" {
		return pin, true
	}
	return pin, user == a.user && gotPass == a.pass
}
