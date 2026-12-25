package ss2022

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/nadoo/glider/rule"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type echoHandler struct {
	t      *testing.T
	wantTo string
}

func (h *echoHandler) NewConnection(ctx context.Context, conn net.Conn, meta M.Metadata) error {
	defer conn.Close()
	if meta.Destination.String() != h.wantTo {
		h.t.Errorf("destination = %q, want %q", meta.Destination.String(), h.wantTo)
		return nil
	}
	if _, err := io.WriteString(conn, "hello"); err != nil {
		return err
	}
	_, _ = io.Copy(conn, conn)
	return nil
}

func (h *echoHandler) NewPacketConnection(context.Context, N.PacketConn, M.Metadata) error {
	return nil
}

func (h *echoHandler) NewError(context.Context, error) {}

func randomPSK(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestSS2022DialRoundTrip(t *testing.T) {
	cases := []struct {
		name    string
		method  string
		keySize int
		multi   bool
	}{
		{name: "aes-128-gcm", method: "2022-blake3-aes-128-gcm", keySize: 16},
		{name: "aes-128-gcm-eih", method: "2022-blake3-aes-128-gcm", keySize: 16, multi: true},
		{name: "aes-256-gcm", method: "2022-blake3-aes-256-gcm", keySize: 32},
		{name: "chacha20-poly1305", method: "2022-blake3-chacha20-poly1305", keySize: 32},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const target = "example.com:443"
			handler := &echoHandler{t: t, wantTo: target}

			var clientPass string
			var handleConn func(net.Conn)
			if tc.multi {
				serverPSK := randomPSK(t, tc.keySize)
				userPSK := randomPSK(t, tc.keySize)
				clientPass = serverPSK + ":" + userPSK
				svc, err := shadowaead_2022.NewMultiServiceWithPassword[string](tc.method, serverPSK, 60, handler, nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := svc.UpdateUsersWithPasswords([]string{"u1"}, []string{userPSK}); err != nil {
					t.Fatal(err)
				}
				handleConn = func(c net.Conn) {
					_ = svc.NewConnection(context.Background(), c, M.Metadata{Source: M.SocksaddrFromNet(c.RemoteAddr())})
				}
			} else {
				psk := randomPSK(t, tc.keySize)
				clientPass = psk
				svc, err := shadowaead_2022.NewServiceWithPassword(tc.method, psk, 60, handler, nil)
				if err != nil {
					t.Fatal(err)
				}
				handleConn = func(c net.Conn) {
					_ = svc.NewConnection(context.Background(), c, M.Metadata{Source: M.SocksaddrFromNet(c.RemoteAddr())})
				}
			}

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go handleConn(c)
				}
			}()

			u := &url.URL{
				Scheme: "ss2022",
				User:   url.UserPassword(tc.method, clientPass),
				Host:   ln.Addr().String(),
			}
			d, err := rule.ForwarderFromURL(u.String(), "", 0, 0)
			if err != nil {
				t.Fatalf("ForwarderFromURL: %v", err)
			}

			conn, err := d.Dial("tcp", target)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer conn.Close()

			conn.SetDeadline(time.Now().Add(3 * time.Second))
			greeting := make([]byte, 5)
			if _, err := io.ReadFull(conn, greeting); err != nil || string(greeting) != "hello" {
				t.Fatalf("server-first greeting: %v", err)
			}
			want := "hello shadowsocks 2022"
			if _, err := conn.Write([]byte(want)); err != nil {
				t.Fatalf("Write: %v", err)
			}
			got := make([]byte, len(want))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("ReadFull: %v", err)
			}
			if string(got) != want {
				t.Fatalf("echo = %q, want %q", got, want)
			}
		})
	}
}

func TestSS2022RejectsInvalid(t *testing.T) {
	if _, err := rule.ForwarderFromURL("ss2022://aes-256-gcm:secret@127.0.0.1:443", "", 0, 0); err == nil {
		t.Fatal("expected error for non-ss2022 method")
	}
	if _, err := rule.ForwarderFromURL("ss2022://2022-blake3-aes-128-gcm:not-base64!@127.0.0.1:443", "", 0, 0); err == nil {
		t.Fatal("expected error for invalid base64 PSK")
	}
}
