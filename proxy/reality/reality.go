// Package reality registers a VLESS client for REALITY servers as the glider scheme "reality",
// with or without the xtls-rprx-vision flow:
//
//	reality://UUID@host:port?sni=SNI&pbk=PUBLIC_KEY[&sid=SHORT_ID][&flow=xtls-rprx-vision][&fp=chrome][&mlkem=1]
//
// It dials TCP only and behaves like mihomo, the client Clash Meta subscriptions are written for: a
// uTLS ClientHello (fp: chrome, firefox, safari, ios, android, edge, 360 or qq) without the
// X25519MLKEM768 key share, which old REALITY servers fail with; mlkem=1 keeps it.
package reality

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nadoo/glider/proxy"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/hkdf"
)

func init() {
	proxy.RegisterDialer("reality", NewDialer)
	proxy.AddUsage("reality", `
REALITY (VLESS) client scheme:
  reality://UUID@host:port?sni=SNI&pbk=PUBLIC_KEY[&sid=SHORT_ID][&flow=xtls-rprx-vision][&fp=chrome][&mlkem=1]
`)
}

const flowVision = "xtls-rprx-vision"

var fingerprints = map[string]utls.ClientHelloID{
	"chrome":  utls.HelloChrome_Auto,
	"firefox": utls.HelloFirefox_Auto,
	"safari":  utls.HelloSafari_Auto,
	"ios":     utls.HelloIOS_Auto,
	"android": utls.HelloAndroid_11_OkHttp,
	"edge":    utls.HelloEdge_Auto,
	"360":     utls.Hello360_Auto,
	"qq":      utls.HelloQQ_Auto,
}

// Reality dials VLESS through a REALITY server.
type Reality struct {
	dialer proxy.Dialer
	addr   string
	uuid   [16]byte
	sni    string
	pub    *ecdh.PublicKey
	sid    [8]byte
	vision bool
	hello  utls.ClientHelloID
	mlkem  bool
}

// NewDialer creates a REALITY dialer from a URL.
func NewDialer(s string, d proxy.Dialer) (proxy.Dialer, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("[reality] parse url: %w", err)
	}
	if u.Port() == "" {
		return nil, errors.New("[reality] host:port required")
	}
	r := &Reality{dialer: d, addr: u.Host, sni: u.Hostname(), hello: utls.HelloChrome_Auto}
	if r.uuid, err = parseUUID(u.User.Username()); err != nil {
		return nil, err
	}
	q := u.Query()
	pub, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(q.Get("pbk"), "="))
	if err == nil {
		r.pub, err = ecdh.X25519().NewPublicKey(pub)
	}
	if err != nil {
		return nil, errors.New("[reality] invalid public key (pbk)")
	}
	sid, err := hex.DecodeString(q.Get("sid"))
	if err != nil || len(sid) > len(r.sid) {
		return nil, errors.New("[reality] invalid short id (sid)")
	}
	copy(r.sid[:], sid)
	switch q.Get("flow") {
	case "":
	case flowVision:
		r.vision = true
	default:
		return nil, fmt.Errorf("[reality] unsupported flow %q", q.Get("flow"))
	}
	if sni := q.Get("sni"); sni != "" {
		r.sni = sni
	}
	if id, ok := fingerprints[strings.ToLower(q.Get("fp"))]; ok {
		r.hello = id
	}
	r.mlkem = q.Get("mlkem") == "1"
	return r, nil
}

// parseUUID reads a UUID, or maps another short string to one as Xray does (UUIDv5, nil namespace).
func parseUUID(s string) (id [16]byte, err error) {
	if h := strings.ReplaceAll(s, "-", ""); len(h) == 32 {
		if _, err := hex.Decode(id[:], []byte(h)); err == nil {
			return id, nil
		}
	}
	if s == "" || len(s) > 30 {
		return id, errors.New("[reality] invalid uuid")
	}
	sum := sha1.Sum(append(make([]byte, 16), s...))
	copy(id[:], sum[:])
	id[6] = id[6]&0x0f | 0x50
	id[8] = id[8]&0x3f | 0x80
	return id, nil
}

// Addr implements proxy.Dialer.
func (r *Reality) Addr() string { return r.addr }

// Dial opens a TCP stream to addr through the REALITY server.
func (r *Reality) Dial(network, addr string) (net.Conn, error) {
	if network != "" && !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("[reality] network %s not supported", network)
	}
	head, err := requestHeader(r.uuid, r.vision, addr)
	if err != nil {
		return nil, err
	}
	raw, err := r.dialer.Dial("tcp", r.addr)
	if err != nil {
		return nil, err
	}
	tc, err := r.handshake(raw)
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("[reality] %s: %w", r.addr, err)
	}
	return &conn{Conn: tc, raw: raw, uuid: r.uuid, vision: r.vision, head: head, padding: r.vision, writeUUID: true}, nil
}

// DialUDP is not supported.
func (r *Reality) DialUDP(network, addr string) (net.PacketConn, error) {
	return nil, proxy.ErrNotSupported
}

var errNotReality = errors.New("the server answered as the site it borrows, not as REALITY")

// handshake runs the TLS handshake REALITY hides in. The session ID carries a timestamp and the
// short ID, sealed with a key derived from the server's public key; the server proves it holds the
// private key by signing a throwaway certificate with that key. Any other certificate is the real
// site's, which the server passes through to clients that can't authenticate.
func (r *Reality) handshake(raw net.Conn) (net.Conn, error) {
	raw.SetDeadline(time.Now().Add(10 * time.Second))
	defer raw.SetDeadline(time.Time{})

	var authKey []byte
	cfg := &utls.Config{
		ServerName:             r.sni,
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
		VerifyPeerCertificate: func(certs [][]byte, _ [][]*x509.Certificate) error {
			if len(certs) == 0 {
				return errNotReality
			}
			cert, err := x509.ParseCertificate(certs[0])
			if err != nil {
				return err
			}
			pub, ok := cert.PublicKey.(ed25519.PublicKey)
			mac := hmac.New(sha512.New, authKey)
			mac.Write(pub)
			if !ok || !hmac.Equal(mac.Sum(nil), cert.Signature) {
				return errNotReality
			}
			return nil
		},
	}
	spec, err := utls.UTLSIdToSpec(r.hello)
	if err != nil {
		return nil, err
	}
	if !r.mlkem {
		for _, ext := range spec.Extensions {
			switch e := ext.(type) {
			case *utls.SupportedCurvesExtension:
				e.Curves = slices.DeleteFunc(e.Curves, func(c utls.CurveID) bool { return c == utls.X25519MLKEM768 })
			case *utls.KeyShareExtension:
				e.KeyShares = slices.DeleteFunc(e.KeyShares, func(k utls.KeyShare) bool { return k.Group == utls.X25519MLKEM768 })
			}
		}
	}
	uc := utls.UClient(&recordConn{Conn: raw}, cfg, utls.HelloCustom)
	if err := uc.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	if err := uc.BuildHandshakeState(); err != nil {
		return nil, err
	}

	hello := uc.HandshakeState.Hello
	keys := uc.HandshakeState.State13.KeyShareKeys
	if keys == nil || (keys.Ecdhe == nil && keys.MlkemEcdhe == nil) {
		return nil, errors.New("the fingerprint offers no X25519 key share")
	}
	ecdhe := keys.Ecdhe // the server takes the plain X25519 share when there is one
	if ecdhe == nil {
		ecdhe = keys.MlkemEcdhe
	}
	shared, err := ecdhe.ECDH(r.pub)
	if err != nil {
		return nil, err
	}
	authKey = make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, hello.Random[:20], []byte("REALITY")), authKey); err != nil {
		return nil, err
	}

	// The session ID sits at a fixed place in the hello: after type, length, version and random.
	if len(hello.Raw) < 71 || hello.Raw[38] != 32 || len(hello.SessionId) != 32 {
		return nil, errors.New("the ClientHello has no 32-byte session ID")
	}
	sessionID := hello.Raw[39:71]
	clear(sessionID) // the hello is sealed with a zero session ID as additional data
	plain := make([]byte, 16)
	plain[0], plain[1], plain[2] = 1, 8, 2 // the client version mihomo sends
	binary.BigEndian.PutUint32(plain[4:], uint32(time.Now().Unix()))
	copy(plain[8:], r.sid[:])
	block, _ := aes.NewCipher(authKey)
	aead, _ := cipher.NewGCM(block)
	sealed := aead.Seal(nil, hello.Random[20:], plain, hello.Raw)
	copy(sessionID, sealed)
	copy(hello.SessionId, sealed)

	if err := uc.Handshake(); err != nil {
		return nil, err
	}
	return uc, nil
}

// recordConn gives the TLS client one record at a time. When the server switches the Vision
// downlink to direct, everything after that record is raw, so the TLS client must not have read any
// of it: reading only up to record boundaries leaves those bytes in the socket.
type recordConn struct {
	net.Conn
	hdr  [5]byte
	hn   int // header bytes read
	left int // body bytes left in the current record
}

func (c *recordConn) Read(p []byte) (int, error) {
	if c.left == 0 {
		p = p[:min(len(p), len(c.hdr)-c.hn)]
		n, err := c.Conn.Read(p)
		c.hn += copy(c.hdr[c.hn:], p[:n])
		if c.hn == len(c.hdr) {
			c.hn, c.left = 0, int(binary.BigEndian.Uint16(c.hdr[3:]))
		}
		return n, err
	}
	n, err := c.Conn.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}

// requestHeader is the VLESS request: version 0, UUID, addons (the flow, as protobuf field 1),
// command 1 (TCP), port and address.
func requestHeader(uuid [16]byte, vision bool, addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("[reality] bad port in %s", addr)
	}
	b := append([]byte{0}, uuid[:]...)
	if vision {
		b = append(b, 2+byte(len(flowVision)), 0x0a, byte(len(flowVision)))
		b = append(b, flowVision...)
	} else {
		b = append(b, 0)
	}
	b = append(b, 1, byte(port>>8), byte(port))
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip = ip.Unmap(); ip.Is4() {
			b = append(b, 1)
		} else {
			b = append(b, 3)
		}
		return append(b, ip.AsSlice()...), nil
	}
	if len(host) > 255 {
		return nil, fmt.Errorf("[reality] host name too long: %s", host)
	}
	b = append(b, 2, byte(len(host)))
	return append(b, host...), nil
}

// Vision block commands.
const (
	cmdContinue byte = 0
	cmdEnd      byte = 1
	cmdDirect   byte = 2
)

// What the next downlink bytes are.
const (
	stVersion = iota // response version and addons length
	stAddons         // response addons, skipped
	stUUID           // our UUID, in front of the first padded block
	stBlock          // a block header
	stContent
	stPadding
	stPlain  // the rest comes through TLS as is
	stDirect // the rest comes raw on the TCP connection
)

// conn is one VLESS stream; the request header goes out with the first write. With the Vision flow
// the first writes and the server's first replies are padded blocks,
//
//	[UUID, first block only] command(1) content length(2) padding length(2) content padding
//
// until a block's command ends the padding. End means the rest comes through TLS as is. Direct, which
// only the server sends, means the rest comes raw on the TCP connection: the inner TLS stream, no
// longer wrapped in the outer one. This client always ends its own padding with End, so everything
// it writes stays inside TLS.
type conn struct {
	net.Conn          // REALITY's TLS connection
	raw      net.Conn // the TCP connection under it
	uuid     [16]byte
	vision   bool

	wmu       sync.Mutex
	head      []byte // the request header, until the first write sends it
	padding   bool   // writes are still padded
	writeUUID bool   // the next block is the first
	isTLS     bool   // the first write was a TLS ClientHello
	padded    int    // writes padded so far

	once sync.Once
	rmu  sync.Mutex
	st   int
	acc  []byte   // a field read in part: version and addons length, UUID, or block header
	need int      // addons, content or padding bytes left
	cmd  byte     // the current block's command
	pad  int      // the current block's padding length
	buf  []byte   // one TLS record's plaintext
	out  [][]byte // downlink data not yet returned
	err  error
}

func (c *conn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.head == nil && (!c.padding || len(p) == 0) {
		if len(p) == 0 {
			return 0, nil
		}
		return c.Conn.Write(p)
	}
	b := c.head
	c.head = nil
	if c.padding {
		b = c.appendPadded(b, p)
	} else {
		b = append(b, p...)
	}
	if _, err := c.Conn.Write(b); err != nil {
		return 0, err
	}
	return len(p), nil
}

// appendPadded appends p to b as padded blocks. A first write that is a TLS ClientHello keeps the
// padding going until the inner TLS sends application data, as Xray's client does; other streams
// are padded once.
func (c *conn) appendPadded(b, p []byte) []byte {
	if len(p) == 0 { // the header on its own, padded long so its length doesn't show
		return c.block(b, nil, cmdContinue, true)
	}
	if c.padded == 0 {
		c.isTLS = len(p) >= 6 && p[0] == 0x16 && p[1] == 0x03 && p[5] == 0x01
	}
	c.padded++
	end := !c.isTLS || c.padded >= 8 || bytes.HasPrefix(p, []byte{0x17, 0x03, 0x03})
	for len(p) > 0 {
		n := min(len(p), 8192-21-1) // Xray's receiver takes blocks that fit its 8 KiB buffers
		cmd := cmdContinue
		if end && n == len(p) {
			cmd = cmdEnd
		}
		b = c.block(b, p[:n], cmd, c.isTLS)
		p = p[n:]
	}
	c.padding = !end
	return b
}

func (c *conn) block(b, content []byte, cmd byte, long bool) []byte {
	pad := rand.IntN(256)
	if long && len(content) < 900 {
		pad = 900 - len(content) + rand.IntN(500)
	}
	pad = min(pad, 8192-21-len(content))
	if c.writeUUID {
		b = append(b, c.uuid[:]...)
		c.writeUUID = false
	}
	b = append(b, cmd, byte(len(content)>>8), byte(len(content)), byte(pad>>8), byte(pad))
	b = append(b, content...)
	return append(b, make([]byte, pad)...)
}

func (c *conn) Read(p []byte) (int, error) {
	// A protocol where the server speaks first never writes; send the header on its own then.
	c.once.Do(func() { time.AfterFunc(500*time.Millisecond, func() { c.Write(nil) }) })
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for len(c.out) == 0 {
		if c.err != nil {
			return 0, c.err
		}
		switch c.st {
		case stPlain:
			return c.Conn.Read(p)
		case stDirect:
			return c.raw.Read(p)
		}
		if c.buf == nil {
			c.buf = make([]byte, 32<<10) // a whole record (16 KiB at most), so TLS keeps none of it
		}
		n, err := c.Conn.Read(c.buf)
		c.unpad(c.buf[:n])
		if err != nil && len(c.out) == 0 {
			return 0, err
		}
	}
	n := copy(p, c.out[0])
	if c.out[0] = c.out[0][n:]; len(c.out[0]) == 0 {
		c.out = c.out[1:]
	}
	return n, nil
}

// unpad reads a chunk of downlink TLS plaintext: the response header, then with Vision the padded
// blocks, adding what they carry to c.out. Every field may be split across chunks.
func (c *conn) unpad(b []byte) {
	for len(b) > 0 && c.err == nil {
		switch c.st {
		case stVersion:
			if b = c.collect(b, 2); len(c.acc) < 2 {
				return
			}
			if c.acc[0] != 0 {
				c.err = fmt.Errorf("[reality] unexpected response version %d", c.acc[0])
				return
			}
			c.st, c.need, c.acc = stAddons, int(c.acc[1]), c.acc[:0]
		case stAddons, stPadding:
			n := min(c.need, len(b))
			b, c.need = b[n:], c.need-n
		case stUUID:
			b = c.collect(b, 16)
			if !bytes.Equal(c.acc, c.uuid[:len(c.acc)]) { // not padded after all: this is data
				c.out = append(c.out, c.acc)
				c.st, c.acc = stPlain, nil
			} else if len(c.acc) == 16 {
				c.st, c.acc = stBlock, c.acc[:0]
			}
		case stBlock:
			if b = c.collect(b, 5); len(c.acc) < 5 {
				return
			}
			h := c.acc
			c.st, c.cmd, c.need, c.pad = stContent, h[0], int(h[1])<<8|int(h[2]), int(h[3])<<8|int(h[4])
			c.acc = c.acc[:0]
		case stContent:
			n := min(c.need, len(b))
			c.out = append(c.out, b[:n])
			b, c.need = b[n:], c.need-n
		default: // stPlain, or stDirect, after which nothing should come inside TLS
			c.out = append(c.out, b)
			return
		}
		c.settle()
	}
}

// collect moves bytes from b to c.acc until it holds n.
func (c *conn) collect(b []byte, n int) []byte {
	k := min(n-len(c.acc), len(b))
	c.acc = append(c.acc, b[:k]...)
	return b[k:]
}

// settle takes the steps that need no more bytes: past finished addons, content and padding.
func (c *conn) settle() {
	if c.st == stAddons && c.need == 0 {
		c.st = stPlain
		if c.vision {
			c.st = stUUID
		}
	}
	if c.st == stContent && c.need == 0 {
		c.st, c.need = stPadding, c.pad
	}
	if c.st == stPadding && c.need == 0 {
		switch c.cmd {
		case cmdContinue:
			c.st = stBlock
		case cmdDirect:
			c.st = stDirect
		default:
			c.st = stPlain
		}
	}
}
