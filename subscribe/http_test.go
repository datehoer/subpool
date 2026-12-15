package subscribe

import "testing"

func TestClashHTTPTransport(t *testing.T) {
	for _, tc := range []struct {
		typ  string
		tls  any
		want string
	}{
		{"http", nil, "http://[2001:db8::1]:8443"},
		{"http", false, "http://[2001:db8::1]:8443"},
		{"http", "yes", "https://[2001:db8::1]:8443?sni=proxy.example"},
		{"https", false, "https://[2001:db8::1]:8443?sni=proxy.example"},
		{"HTTPS", nil, "https://[2001:db8::1]:8443?sni=proxy.example"},
		{"http", "unexpected", ""},
	} {
		got, err := ClashProxyToForward(ClashProxy{Type: tc.typ, TLS: tc.tls, Server: "2001:db8::1", Port: 8443, ServerName: "proxy.example"})
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("type=%s tls=%v: got %q err=%v", tc.typ, tc.tls, got, err)
		}
	}
}
