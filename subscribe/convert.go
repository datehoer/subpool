package subscribe

import (
	"fmt"
	"net/url"
	"strings"
)

// FormatConvert converts a single v2rayN node URI into a glider forward URL.
//
// Recovered from: github.com/nadoo/glider/proxy.FormatConvert
// which dispatches to convertSS / convertSSR / convertVmess / convertTrojan.
func FormatConvert(line string) (string, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", nil
	}

	scheme, _, ok := strings.Cut(line, "://")
	if !ok {
		return "", fmt.Errorf("invalid node: %s", line)
	}

	switch strings.ToLower(scheme) {
	case "ss":
		return convertSS(line)
	case "ss2022":
		u, err := url.Parse(line)
		if err != nil || u.Hostname() == "" || u.Port() == "" {
			return "", fmt.Errorf("invalid ss2022 endpoint")
		}
		password, _ := u.User.Password()
		return formatSS2022URL(u.User.Username(), password, u.Host)
	case "ssr":
		return convertSSR(line)
	case "vmess":
		return convertVmess(line)
	case "trojan":
		return convertTrojan(line)
	case "hy2", "hysteria2":
		// already glider-compatible URL from clash converter; pass through
		return line, nil
	case "vless":
		return convertVless(line)
	case "socks", "socks5", "http", "https":
		// pass through — glider may understand some of these as-is
		return line, nil
	default:
		return "", fmt.Errorf("unsupported scheme: %s", scheme)
	}
}

// convertVless reads a vless:// share link as the Clash node it describes.
func convertVless(line string) (string, error) {
	u, err := url.Parse(line)
	if err != nil {
		return "", err
	}
	q := u.Query()
	p := ClashProxy{
		Name: u.Fragment, Type: "vless", Server: u.Hostname(), Port: u.Port(), UUID: u.User.Username(),
		Network: q.Get("type"), ServerName: q.Get("sni"), Flow: q.Get("flow"), ClientFP: q.Get("fp"),
	}
	switch q.Get("security") {
	case "reality":
		p.TLS, p.RealityOpts = true, &RealityOpts{PublicKey: q.Get("pbk"), ShortID: q.Get("sid")}
	case "tls":
		p.TLS = true
	}
	if p.Network == "ws" {
		p.WSOpts = map[string]interface{}{"path": q.Get("path"), "headers": map[string]interface{}{"Host": q.Get("host")}}
	}
	return clashVless(p)
}
