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

func TestParseQuota(t *testing.T) {
	q := parseQuota("upload=62881145; download=383510223; total=1.073741824E11; expire=")
	if *q != (Quota{Upload: 62881145, Download: 383510223, Total: 107374182400}) || parseQuota("") != nil {
		t.Fatalf("%+v", q)
	}
}

func TestRealityVless(t *testing.T) {
	want := "reality://22222222-2222-2222-2222-222222222222@1.2.3.4:443?flow=xtls-rprx-vision&fp=chrome&pbk=PK&sid=0123&sni=www.example.com"
	out, err := FormatConvert("vless://22222222-2222-2222-2222-222222222222@1.2.3.4:443?encryption=none&security=reality&sni=www.example.com&fp=chrome&pbk=PK&sid=0123&type=tcp&flow=xtls-rprx-vision#n")
	if err != nil || out != want {
		t.Fatalf("share link: %s (%v)", out, err)
	}
	fwds, err := ParseClashYAML([]byte(`proxies:
  - {name: r, type: vless, server: 1.2.3.4, port: 443, uuid: 22222222-2222-2222-2222-222222222222, network: tcp, tls: true, flow: xtls-rprx-vision, servername: www.example.com, client-fingerprint: chrome, reality-opts: {public-key: PK, short-id: 0123}}
  - {name: g, type: vless, server: 1.2.3.4, port: 443, uuid: 22222222-2222-2222-2222-222222222222, network: grpc, tls: true, reality-opts: {public-key: PK}}
`))
	if err != nil || len(fwds) != 1 || fwds[0] != want {
		t.Fatalf("clash: %v (%v)", fwds, err)
	}
	if out, _ := FormatConvert("vless://u@h.com:443?security=tls&type=ws&path=%2Fws&host=cdn.com&sni=cdn.com"); out != "wss://h.com:443/ws?host=cdn.com&skipVerify=true,vless://u@" {
		t.Fatalf("ws share link: %s", out)
	}
}

func TestNativeSS2022Subscription(t *testing.T) {
	line := "ss2022://2022-blake3-aes-128-gcm:" + base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")) + "@node.test:443"
	for _, input := range []string{line, line + "#name", base64.StdEncoding.EncodeToString([]byte(line + "\n"))} {
		nodes, err := ParseAndConvert(input)
		if err != nil || len(nodes) != 1 || nodes[0] != line {
			t.Fatalf("native SS2022 not converted, count %d, err %v", len(nodes), err)
		}
	}
	if _, err := ParseAndConvert("ss2022://invalid@node.test:443"); err == nil {
		t.Fatal("accepted invalid SS2022")
	}
}
