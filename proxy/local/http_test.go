package local

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/nadoo/glider/proxy"
	"github.com/nadoo/glider/rule"

	"github.com/datehoer/subpool/pool"
)

type echoDialer struct {
	id string
}

func (d *echoDialer) Addr() string { return d.id }
func (d *echoDialer) Dial(string, string) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		r := bufio.NewReader(server)
		for {
			line, err := r.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		body := []byte(d.id)
		fmt.Fprintf(server, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	}()
	return client, nil
}
func (d *echoDialer) DialUDP(string, string) (net.PacketConn, error) {
	return nil, io.ErrClosedPipe
}

func init() {
	proxy.RegisterDialer("echo-node", func(rawURL string, _ proxy.Dialer) (proxy.Dialer, error) {
		u, err := url.Parse(rawURL)
		id := rawURL
		if err == nil && u.Host != "" {
			id = u.Host
		}
		return &echoDialer{id: id}, nil
	})
}

func startTestProxy(t *testing.T, forwards []string) (proxyURL string, hot *pool.HotPool) {
	t.Helper()
	hot = pool.New(rule.Strategy{Check: "disable", Strategy: "random"})
	if err := hot.Swap(forwards); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hot.Close)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	if err := ListenAndServe("http://user:pass@"+addr, hot); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if err == nil {
			c.Close()
			return "http://user:pass@" + addr, hot
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("proxy did not listen")
	return "", nil
}

func proxyClient(proxyURL string, pin string) *http.Client {
	u, _ := url.Parse(proxyURL)
	tr := &http.Transport{Proxy: http.ProxyURL(u)}
	if pin != "" {
		tr.ProxyConnectHeader = http.Header{HeaderPin: []string{pin}}
		orig := tr.Proxy
		tr.Proxy = func(r *http.Request) (*url.URL, error) {
			r.Header.Set(HeaderPin, pin)
			return orig(r)
		}
	}
	return &http.Client{Transport: tr, Timeout: 3 * time.Second}
}

func TestHTTPWhoamiAndPin(t *testing.T) {
	proxyURL, hot := startTestProxy(t, []string{"echo-node://node-a:80", "echo-node://node-b:80"})
	client := proxyClient(proxyURL, "")
	resp, err := client.Get("http://whoami.subpool/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get(HeaderNode) == "" {
		t.Fatalf("whoami missing node header: %+v", resp.Header)
	}
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	key := body["key"].(string)
	if hot.LookupPin(key) == nil {
		t.Fatalf("whoami key %s not in pool", key)
	}

	pinned := proxyClient(proxyURL, key)
	got, err := pinned.Get("http://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	b, _ := io.ReadAll(got.Body)
	want := hot.Stat(hot.LookupPin(key)).Addr
	if string(b) != want {
		t.Fatalf("pinned body %q want %q header %s", b, want, got.Header.Get(HeaderNode))
	}
	if got.Header.Get(HeaderNode) != key {
		t.Fatalf("response key %s want %s", got.Header.Get(HeaderNode), key)
	}
}

func TestHTTPUserPlusPin(t *testing.T) {
	proxyURL, hot := startTestProxy(t, []string{"echo-node://node-a:80", "echo-node://node-b:80"})
	key := hot.Nodes()[1].Key
	u, _ := url.Parse(proxyURL)
	u.User = url.UserPassword("user+"+key, "pass")
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}, Timeout: 3 * time.Second}
	resp, err := client.Get("http://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if string(b) != hot.Nodes()[1].Addr {
		t.Fatalf("body %q want %q", b, hot.Nodes()[1].Addr)
	}
}

func TestHTTPUnknownPin(t *testing.T) {
	proxyURL, _ := startTestProxy(t, []string{"echo-node://node-a:80"})
	resp, err := proxyClient(proxyURL, "deadbeef00").Get("http://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway && resp.StatusCode != 502 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	who, err := proxyClient(proxyURL, "deadbeef00").Get("http://whoami.subpool/")
	if err != nil {
		t.Fatal(err)
	}
	defer who.Body.Close()
	if who.StatusCode != http.StatusNotFound {
		t.Fatalf("whoami unknown pin status %d", who.StatusCode)
	}
}

func TestHTTPUnpinnedStillWorks(t *testing.T) {
	proxyURL, hot := startTestProxy(t, []string{"echo-node://node-a:80"})
	resp, err := proxyClient(proxyURL, "").Get("http://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if string(b) != hot.Nodes()[0].Addr {
		t.Fatalf("body %q", b)
	}
	if resp.Header.Get(HeaderNode) != hot.Nodes()[0].Key {
		t.Fatalf("header %s", resp.Header.Get(HeaderNode))
	}
}

func TestSplitPinUser(t *testing.T) {
	user, pin := splitPinUser("user+abc", "user")
	if user != "user" || pin != "abc" {
		t.Fatalf("%s %s", user, pin)
	}
	user, pin = splitPinUser("user", "user")
	if pin != "" || user != "user" {
		t.Fatalf("%s %s", user, pin)
	}
}
