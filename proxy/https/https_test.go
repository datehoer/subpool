package https

import (
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/datehoer/subpool/subscribe"
	"github.com/nadoo/glider/rule"
)

func TestVerifiedProxyConnect(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.TLS == nil || r.TLS.ServerName != "example.com" || r.Method != "CONNECT" || r.Host != "origin.test:443" {
			t.Error("unexpected CONNECT target, method or TLS name")
			w.WriteHeader(400)
			return
		}
		expected := "Basic " + base64.StdEncoding.EncodeToString([]byte("a,b:p@ss:#%?,"))
		if r.Header.Get("Proxy-Authorization") != expected {
			w.WriteHeader(407)
			return
		}
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		fmt.Fprint(rw, "HTTP/1.1 200 Connection Established\r\n\r\ngreeting")
		rw.Flush()
		io.CopyN(c, rw, 4)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	for _, tc := range []struct {
		name, sni, pass string
		trusted         bool
		want            int32
	}{
		{"unknown CA", "example.com", "p@ss:#%?,", false, 0},
		{"wrong name", "wrong.test", "p@ss:#%?,", true, 0},
		{"wrong credentials", "example.com", "bad", true, 1},
		{"authenticated tunnel", "example.com", "p@ss:#%?,", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := requests.Load()
			forwards, err := subscribe.ParseClashYAML([]byte(fmt.Sprintf(`proxies:
  - {name: demo, type: http, server: 127.0.0.1, port: %s, tls: true, sni: %s, skip-cert-verify: true, username: 'a,b', password: '%s'}`, port, tc.sni, tc.pass)))
			if err != nil || len(forwards) != 1 {
				t.Fatal(err)
			}
			f, err := rule.ForwarderFromURL(forwards[0], "", time.Second, 0)
			if err != nil {
				t.Fatal(err)
			}
			d, ok := f.Dialer.(*dialer)
			if !ok || d.config.InsecureSkipVerify {
				t.Fatal("expected verified HTTPS transport")
			}
			if tc.trusted {
				d.config.RootCAs = x509.NewCertPool()
				d.config.RootCAs.AddCert(server.Certificate())
			}
			c, err := f.Dial("tcp", "origin.test:443")
			if c != nil {
				defer c.Close()
			}
			if got := requests.Load() - before; got != tc.want {
				t.Fatalf("got %d CONNECT requests, want %d", got, tc.want)
			}
			if tc.want == 0 {
				if err == nil || c != nil {
					t.Fatal("invalid certificate accepted")
				}
				return
			}
			if tc.pass == "bad" {
				if err == nil || !strings.Contains(err.Error(), "407") || c != nil {
					t.Fatal("expected proxy authentication failure")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			c.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err = io.WriteString(c, "ping"); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, len("greetingping"))
			if _, err = io.ReadFull(c, buf); err != nil || string(buf) != "greetingping" {
				t.Fatalf("tunnel lost bytes: %q, %v", buf, err)
			}
		})
	}
}
