package local

import (
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/nadoo/glider/proxy"
	"github.com/nadoo/glider/rule"

	"github.com/datehoer/subpool/pool"
)

func TestMixedHTTPReaderLifetime(t *testing.T) {
	hot := pool.New(rule.Strategy{Check: "disable"})
	defer hot.Close()
	if err := hot.Swap([]string{"echo-node://example.test:80"}); err != nil {
		t.Fatal(err)
	}
	// The echo origin responds without waiting for the upload. Recycle the
	// buffered mixed listener repeatedly while the client still has data to send.
	for i := 0; i < 120; i++ {
		c, s := net.Pipe()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		go func() {
			cc := proxy.NewConn(s)
			cc.Peek(1)
			serveHTTPConn(cc, auth{}, hot)
		}()
		method, extra := "GET", ""
		switch i % 3 {
		case 1:
			method, extra = "POST", "Content-Length: 1000\r\n"
		case 2:
			method, extra = "POST", "Transfer-Encoding: chunked\r\n"
		}
		_, err := fmt.Fprintf(c, "%s http://example.test/ HTTP/1.1\r\nHost: example.test\r\n%s\r\n", method, extra)
		if err != nil {
			t.Fatal(err)
		}
		response, err := io.ReadAll(c)
		c.Close()
		if err != nil || !strings.HasSuffix(string(response), "example.test:80") {
			t.Fatalf("response %d: %v %q", i, err, response)
		}
	}
}

func TestSOCKSReplyAfterDial(t *testing.T) {
	for _, tc := range []struct {
		name       string
		empty, pin bool
		code       byte
	}{
		{"empty", true, false, 1}, {"unknown pin", false, true, 1}, {"connected", false, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hot := pool.New(rule.Strategy{Check: "disable"})
			defer hot.Close()
			if !tc.empty {
				if err := hot.Swap([]string{"echo-node://node:80"}); err != nil {
					t.Fatal(err)
				}
			}
			c, s := net.Pipe()
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			go serveSOCKS5Conn(s, auth{user: "user", pass: "pass"}, hot)
			roundTrip := func(request []byte, n int) []byte {
				t.Helper()
				if _, err := c.Write(request); err != nil {
					t.Fatal(err)
				}
				reply := make([]byte, n)
				if _, err := io.ReadFull(c, reply); err != nil {
					t.Fatal(err)
				}
				return reply
			}
			if reply := roundTrip([]byte{5, 1, 2}, 2); reply[1] != 2 {
				t.Fatal(reply)
			}
			user := "user"
			if tc.pin {
				user += "+unknown"
			}
			login := append([]byte{1, byte(len(user))}, user...)
			login = append(login, 4, 'p', 'a', 's', 's')
			if reply := roundTrip(login, 2); reply[1] != 0 {
				t.Fatal(reply)
			}
			reply := roundTrip([]byte{5, 1, 0, 1, 192, 0, 2, 1, 0, 80}, 10)
			if reply[0] != 5 || reply[1] != tc.code {
				t.Fatalf("reply %v, want status %d", reply, tc.code)
			}
			if tc.code == 0 {
				io.WriteString(c, "GET / HTTP/1.1\r\n\r\n")
				buf := make([]byte, 12)
				if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "HTTP/1.1 200" {
					t.Fatalf("echo: %q (%v)", buf, err)
				}
			}
		})
	}
}

func TestWhoamiWithNoHealthyNodes(t *testing.T) {
	proxyURL, hot := startTestProxy(t, []string{"echo-node://node:80"})
	key := hot.Nodes()[0].Key
	hot.LookupPin(key).Disable()
	for _, tc := range []struct {
		pin    string
		status int
	}{{"", 503}, {key, 200}} {
		resp, err := proxyClient(proxyURL, tc.pin).Get("http://whoami.subpool/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Fatalf("pin %q: got %d, want %d", tc.pin, resp.StatusCode, tc.status)
		}
	}
}
