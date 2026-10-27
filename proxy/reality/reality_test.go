package reality

import (
	"bytes"
	"net"
	"testing"
)

var testUUID = [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

func padded(cmd byte, content string, pad int) []byte {
	b := []byte{cmd, byte(len(content) >> 8), byte(len(content)), byte(pad >> 8), byte(pad)}
	return append(append(b, content...), make([]byte, pad)...)
}

// The downlink parser must survive any split, down to one byte per TLS read.
func TestUnpadOneByteAtATime(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stream []byte
		want   string
		st     int
	}{
		{"direct", bytes.Join([][]byte{{0, 0}, testUUID[:], padded(cmdContinue, "hello", 3), padded(cmdContinue, "", 0), padded(cmdDirect, " world", 0)}, nil), "hello world", stDirect},
		{"end then plain", bytes.Join([][]byte{{0, 2, 9, 9}, testUUID[:], padded(cmdEnd, "a", 300), []byte("bc")}, nil), "abc", stPlain},
		{"not padded", []byte{0, 0, 'p', 'l', 'a', 'i', 'n'}, "plain", stPlain},
	} {
		c := &conn{uuid: testUUID, vision: true}
		for i := range tc.stream {
			c.unpad(tc.stream[i : i+1])
		}
		if got := string(bytes.Join(c.out, nil)); got != tc.want || c.st != tc.st || c.err != nil {
			t.Errorf("%s: got %q state %d err %v, want %q state %d", tc.name, got, c.st, c.err, tc.want, tc.st)
		}
	}
}

type sink struct {
	net.Conn
	buf bytes.Buffer
}

func (s *sink) Write(p []byte) (int, error) { return s.buf.Write(p) }

// What the client writes must parse back, through the server's rules, into what it was given.
func TestPaddedWritesRoundTrip(t *testing.T) {
	head, _ := requestHeader(testUUID, true, "example.com:443")
	s := &sink{}
	c := &conn{Conn: s, uuid: testUUID, vision: true, head: head, padding: true, writeUUID: true}
	hello := append([]byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01}, bytes.Repeat([]byte{7}, 600)...)
	app := append([]byte{0x17, 0x03, 0x03, 0x40, 0x00}, bytes.Repeat([]byte{8}, 20000)...)
	for _, p := range [][]byte{hello, app, []byte("after")} {
		if _, err := c.Write(p); err != nil {
			t.Fatal(err)
		}
	}
	if c.padding {
		t.Fatal("application data must end the padding")
	}
	wire := s.buf.Bytes()
	if !bytes.HasPrefix(wire, head) {
		t.Fatal("the request header must lead the first write")
	}
	r := &conn{uuid: testUUID, vision: true, st: stUUID}
	r.unpad(wire[len(head):])
	want := string(hello) + string(app) + "after"
	if got := string(bytes.Join(r.out, nil)); got != want || r.st != stPlain {
		t.Fatalf("round trip gave %d bytes in state %d, want %d bytes in state %d", len(got), r.st, len(want), stPlain)
	}
}

func TestRequestHeader(t *testing.T) {
	for addr, tail := range map[string][]byte{
		"example.com:443": {1, 1, 187, 2, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'},
		"1.2.3.4:80":      {1, 0, 80, 1, 1, 2, 3, 4},
		"[::1]:53":        {1, 0, 53, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
	} {
		b, err := requestHeader(testUUID, false, addr)
		if err != nil || !bytes.Equal(b, append(append([]byte{0}, testUUID[:]...), append([]byte{0}, tail...)...)) {
			t.Errorf("%s: % x (%v)", addr, b, err)
		}
	}
	b, _ := requestHeader(testUUID, true, "1.2.3.4:80")
	if addons := b[17 : 18+b[17]]; !bytes.Equal(addons, append([]byte{18, 0x0a, 16}, flowVision...)) {
		t.Errorf("flow addons: % x", addons)
	}
}

func TestParseURL(t *testing.T) {
	d, err := NewDialer("reality://0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0@1.2.3.4:443?sni=www.example.com&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0&sid=6ba85179e30d4fc2&flow=xtls-rprx-vision&fp=firefox", nil)
	if err != nil {
		t.Fatal(err)
	}
	r := d.(*Reality)
	if r.addr != "1.2.3.4:443" || r.sni != "www.example.com" || !r.vision || r.mlkem || r.sid != [8]byte{0x6b, 0xa8, 0x51, 0x79, 0xe3, 0x0d, 0x4f, 0xc2} {
		t.Fatalf("%+v", r)
	}
	if _, err := NewDialer("reality://0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0@1.2.3.4:443?pbk=short", nil); err == nil {
		t.Fatal("a bad public key must fail")
	}
}
