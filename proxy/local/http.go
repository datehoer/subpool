package local

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/nadoo/glider/pkg/log"
	"github.com/nadoo/glider/proxy"
	"github.com/nadoo/glider/rule"

	"github.com/datehoer/subpool/pool"
)

func serveHTTP(addr string, a auth, hot *pool.HotPool) {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("[http] failed to listen on %s: %v", addr, err)
		return
	}
	log.F("[http] listening TCP on %s", addr)
	for {
		c, err := l.Accept()
		if err != nil {
			log.F("[http] failed to accept: %v", err)
			continue
		}
		go serveHTTPConn(c, a, hot)
	}
}

func serveHTTPConn(cc net.Conn, a auth, hot *pool.HotPool) {
	c := proxy.NewConn(cc)
	defer c.Close()
	req, err := parseHTTPRequest(c)
	if err != nil {
		log.F("[http] can not parse request from %s, error: %v", cc.RemoteAddr(), err)
		return
	}
	user, pass, _ := extractUserPass(req.auth)
	pin, ok := checkAuth(user, pass, a)
	if !ok {
		io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n")
		return
	}
	if h := req.header.Get(HeaderPin); h != "" {
		pin = h
	}
	req.header.Del(HeaderPin)

	if isWhoami(req.target) && req.method != "CONNECT" {
		writeWhoami(c, hot, pin)
		return
	}

	rc, dialer, err := hot.DialWithPin("tcp", req.target, pin)
	if err != nil {
		fmt.Fprintf(c, "%s 502 ERROR\r\nConnection: close\r\n\r\n", req.proto)
		log.F("[http] %s <-> %s via %s, error in dial: %v", cc.RemoteAddr(), req.target, dialer.Addr(), err)
		return
	}
	defer rc.Close()
	node := nodeMeta(hot, dialer)

	if req.method == "CONNECT" {
		fmt.Fprintf(c, "HTTP/1.1 200 Connection established\r\n%s: %s\r\n%s: %s\r\n\r\n",
			HeaderNode, node.Key, HeaderAddr, node.Addr)
		log.F("[http] %s <-> %s [c] via %s pin=%s", cc.RemoteAddr(), req.uri, dialer.Addr(), node.Key)
		if err = proxy.Relay(c, rc); err != nil && !strings.Contains(err.Error(), "use of closed") {
			log.F("[http] %s <-> %s via %s, relay error: %v", cc.RemoteAddr(), req.uri, dialer.Addr(), err)
			hot.Record(dialer, false)
		}
		return
	}

	if err := req.writeTo(rc); err != nil {
		return
	}
	// The mixed listener returns c.Reader() to a shared pool on Close.
	// Never release it while an upload is waiting for bytes or an upstream write.
	if req.bodyLen != 0 {
		done := make(chan struct{})
		go func() {
			defer close(done)
			var err error
			if req.bodyLen > 0 {
				_, err = io.CopyN(rc, c, req.bodyLen)
			} else {
				// Preserve chunk framing and trailers. The upstream closes after this request.
				_, err = proxy.Copy(rc, c)
			}
			if err != nil {
				rc.SetReadDeadline(time.Now())
			}
		}()
		defer func() {
			c.SetReadDeadline(time.Now())
			rc.SetWriteDeadline(time.Now())
			<-done
		}()
	}
	if err := copyHTTPResponse(rc, c, node); err != nil {
		return
	}
	log.F("[http] %s <-> %s via %s pin=%s", cc.RemoteAddr(), req.target, dialer.Addr(), node.Key)
}

type httpReq struct {
	bodyLen                                int64
	method, uri, proto, auth, target, ruri string
	header                                 textproto.MIMEHeader
}

func parseHTTPRequest(c net.Conn) (*httpReq, error) {
	var r *bufio.Reader
	switch v := c.(type) {
	case *proxy.Conn:
		r = v.Reader()
	default:
		r = bufio.NewReader(c)
	}
	tpr := textproto.NewReader(r)
	line, err := tpr.ReadLine()
	if err != nil {
		return nil, err
	}
	method, uri, proto, ok := parseStartLine(line)
	if !ok {
		return nil, fmt.Errorf("bad request line: %s", line)
	}
	header, err := tpr.ReadMIMEHeader()
	if err != nil {
		return nil, err
	}
	auth := header.Get("Proxy-Authorization")
	header.Del("Proxy-Authorization")
	header.Del("Proxy-Connection")
	header.Set("Connection", "close")

	justAuthority := method == "CONNECT" && !strings.HasPrefix(uri, "/")
	parseURI := uri
	if justAuthority {
		parseURI = "http://" + uri
	}
	u, err := url.ParseRequestURI(parseURI)
	if err != nil {
		return nil, err
	}
	tgt := u.Host
	if tgt == "" {
		tgt = header.Get("Host")
	}
	if tgt != "" && !strings.Contains(tgt, ":") {
		if method == "CONNECT" {
			tgt += ":443"
		} else {
			tgt += ":80"
		}
	}
	req := &httpReq{method: method, uri: uri, proto: proto, auth: auth, header: header, target: tgt}
	if header.Get("Transfer-Encoding") != "" {
		req.bodyLen = -1
		header.Del("Content-Length")
	} else if length := header.Get("Content-Length"); length != "" {
		req.bodyLen, err = strconv.ParseInt(length, 10, 64)
		if err != nil || req.bodyLen < 0 || len(header.Values("Content-Length")) != 1 {
			return nil, fmt.Errorf("invalid Content-Length")
		}
	}
	if method == "CONNECT" {
		req.ruri = uri
	} else {
		req.ruri = u.RequestURI()
		if req.ruri == "" {
			req.ruri = "/"
		}
	}
	return req, nil
}

func (r *httpReq) writeTo(w io.Writer) error {
	if _, err := fmt.Fprintf(w, "%s %s %s\r\n", r.method, r.ruri, r.proto); err != nil {
		return err
	}
	for key, values := range r.header {
		for _, v := range values {
			if _, err := fmt.Fprintf(w, "%s: %s\r\n", key, v); err != nil {
				return err
			}
		}
	}
	_, err := io.WriteString(w, "\r\n")
	return err
}

func copyHTTPResponse(src io.Reader, dst net.Conn, node pool.NodeStat) error {
	br := bufio.NewReader(src)
	tpr := textproto.NewReader(br)
	line, err := tpr.ReadLine()
	if err != nil {
		return err
	}
	header, err := tpr.ReadMIMEHeader()
	if err != nil {
		return err
	}
	header.Set("Proxy-Connection", "close")
	header.Set("Connection", "close")
	header.Set(HeaderNode, node.Key)
	header.Set(HeaderAddr, node.Addr)
	if _, err := fmt.Fprintf(dst, "%s\r\n", line); err != nil {
		return err
	}
	for key, values := range header {
		for _, v := range values {
			if _, err := fmt.Fprintf(dst, "%s: %s\r\n", key, v); err != nil {
				return err
			}
		}
	}
	if _, err := io.WriteString(dst, "\r\n"); err != nil {
		return err
	}
	_, err = io.Copy(dst, br)
	return err
}

func writeWhoami(w io.Writer, hot *pool.HotPool, pin string) {
	var n pool.NodeStat
	if pin != "" {
		f := hot.LookupPin(pin)
		if f == nil {
			writeJSON(w, 404, map[string]any{"error": "unknown pin", "pin": pin})
			return
		}
		n = hot.Stat(f)
	} else {
		n = hot.Stat(hot.PickEnabled())
	}
	if n.Key == "" {
		writeJSON(w, 503, map[string]any{"error": "no nodes"})
		return
	}
	writeJSON(w, 200, map[string]any{
		"key":     n.Key,
		"addr":    n.Addr,
		"kind":    n.Kind,
		"enabled": n.Enabled,
	}, HeaderNode, n.Key, HeaderAddr, n.Addr)
}

func writeJSON(w io.Writer, status int, bodyMap map[string]any, extraHeaders ...string) {
	body, _ := json.Marshal(bodyMap)
	reason := "OK"
	switch status {
	case 404:
		reason = "Not Found"
	case 503:
		reason = "Service Unavailable"
	}
	var extra string
	for i := 0; i+1 < len(extraHeaders); i += 2 {
		extra += fmt.Sprintf("%s: %s\r\n", extraHeaders[i], extraHeaders[i+1])
	}
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n%sConnection: close\r\n\r\n%s",
		status, reason, len(body), extra, body)
}

func isWhoami(target string) bool {
	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	}
	return strings.EqualFold(host, WhoamiHost)
}

func nodeMeta(hot *pool.HotPool, d proxy.Dialer) pool.NodeStat {
	if f, ok := d.(*rule.Forwarder); ok {
		return hot.Stat(f)
	}
	if d != nil {
		return pool.NodeStat{Addr: d.Addr()}
	}
	return pool.NodeStat{}
}

func parseStartLine(line string) (r1, r2, r3 string, ok bool) {
	s1 := strings.Index(line, " ")
	s2 := strings.Index(line[s1+1:], " ")
	if s1 < 0 || s2 < 0 {
		return
	}
	s2 += s1 + 1
	return line[:s1], line[s1+1 : s2], line[s2+1:], true
}

func extractUserPass(auth string) (username, password string, ok bool) {
	if !strings.HasPrefix(auth, "Basic ") {
		return
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Basic "))
	if err != nil {
		return
	}
	s := string(b)
	idx := strings.IndexByte(s, ':')
	if idx < 0 {
		return
	}
	return s[:idx], s[idx+1:], true
}
