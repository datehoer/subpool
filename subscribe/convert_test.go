package subscribe

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestVmessWS(t *testing.T) {
	info := map[string]interface{}{
		"v": "2", "ps": "test", "add": "1.2.3.4", "port": "443",
		"id": "11111111-1111-1111-1111-111111111111", "aid": "0",
		"net": "ws", "type": "none", "host": "example.com", "path": "/ray", "tls": "tls",
	}
	b, _ := json.Marshal(info)
	line := "vmess://" + base64.StdEncoding.EncodeToString(b)
	out, err := FormatConvert(line)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out, "wss://1.2.3.4:443/ray?host=example.com") {
		t.Fatalf("unexpected: %s", out)
	}
	t.Log(out)
}

func TestSS(t *testing.T) {
	ss := "ss://" + base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:password@8.8.8.8:8388"))
	out, err := FormatConvert(ss)
	if err != nil {
		t.Fatal(err)
	}
	if out != "ss://aes-256-gcm:password@8.8.8.8:8388" {
		t.Fatalf("unexpected: %s", out)
	}
}

func TestFailedSourceKeepsPreviousNodes(t *testing.T) {
	prev := []Loaded{{Forwards: []string{"ss://aes-256-gcm:p@1.2.3.4:8388"}}}
	all, each, err := LoadSources([]Source{{Kind: "file", Path: "/nonexistent"}}, prev)
	if err != nil || len(all) != 1 || each[0].Err == nil || len(each[0].Forwards) != 1 {
		t.Fatalf("all=%v each=%+v err=%v", all, each, err)
	}
	if _, _, err := LoadSources([]Source{{Kind: "file", Path: "/nonexistent"}}, nil); err == nil {
		t.Fatal("a first load with no nodes must fail")
	}
}

func TestRealityVlessSkippedUntilSupported(t *testing.T) {
	if _, err := FormatConvert("vless://22222222-2222-2222-2222-222222222222@1.2.3.4:443?security=reality&pbk=x&flow=xtls-rprx-vision"); err == nil {
		t.Fatal("reality vless must be skipped")
	}
	if _, err := ClashProxyToForward(ClashProxy{Type: "vless", Server: "1.2.3.4", Port: 443, UUID: "u", TLS: true, RealityOpts: map[string]interface{}{"public-key": "x"}}); err == nil {
		t.Fatal("reality vless must be skipped")
	}
}
