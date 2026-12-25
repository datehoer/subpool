package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/datehoer/subpool/pool"
	"github.com/datehoer/subpool/subscribe"
	"github.com/nadoo/glider/rule"
)

func TestRefreshKeepsLastAcceptedSource(t *testing.T) {
	old, refresh := lastLoad, lastRefresh
	defer func() { lastLoad, lastRefresh = old, refresh }()
	lastLoad = nil
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	conf := &Config{SubFiles: []string{a, b}}
	hot := pool.New(rule.Strategy{Check: "disable"})
	defer hot.Close()
	check := func(total int, wantError bool) {
		t.Helper()
		if err := reload(hot, conf); err != nil {
			t.Fatal(err)
		}
		if n, _, _ := hot.Stats(); n != total || lastRefresh.Nodes != total {
			t.Fatalf("pool=%d refresh=%d", n, lastRefresh.Nodes)
		}
		if (lastRefresh.Sources[0].Error != "") != wantError {
			t.Fatal("incorrect validation status")
		}
	}
	const good = "https://a.test:443"
	const bad = "https://a.test:443/unsupported"
	write(a, good)
	write(b, "https://b.test:443")
	check(2, false)
	key := pool.NodeKey(good)
	before := hot.LookupPin(key)
	if before == nil {
		t.Fatal("initial node missing")
	}
	lastLoad[0].Quota = &subscribe.Quota{Total: 1234}
	write(a, bad)
	write(b, "https://changed.test:443")
	check(2, true)
	if hot.LookupPin(key) != before || lastRefresh.Sources[0].Quota.Total != 1234 || hot.LookupPin(pool.NodeKey("https://changed.test:443")) == nil {
		t.Fatal("failed source lost its nodes or blocked another refresh")
	}
	if err := os.Remove(a); err != nil {
		t.Fatal(err)
	}
	check(2, true)
	if hot.LookupPin(key) != before {
		t.Fatal("invalid refresh poisoned fallback")
	}
	write(a, bad+"\nhttps://replacement.test:443\nhttps://changed.test:443")
	check(2, false)
	if hot.LookupPin(key) != nil || len(lastLoad[0].Forwards) != 2 {
		t.Fatal("did not accept valid subset or deduplicate")
	}
}

func TestPickAndHealthAgree(t *testing.T) {
	hot := pool.New(rule.Strategy{Check: "disable"})
	defer hot.Close()
	if err := hot.Swap([]string{"https://proxy.test:443"}); err != nil {
		t.Fatal(err)
	}
	h := statsHandler(hot, &Config{})
	key := hot.Nodes()[0].Key
	f := hot.LookupPin(key)
	for _, ok := range []bool{true, false, true} {
		code := http.StatusOK
		if ok {
			f.Enable()
		} else {
			f.Disable()
			code = http.StatusServiceUnavailable
		}
		for _, route := range []string{"/pick", "/healthz"} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", route, nil))
			if w.Code != code {
				t.Fatalf("%s returned %d, expected %d", route, w.Code, code)
			}
			if route == "/pick" && ok {
				var node pool.NodeStat
				if err := json.Unmarshal(w.Body.Bytes(), &node); err != nil || node.Key != key || !node.Enabled {
					t.Fatal("incorrect pick")
				}
			}
		}
	}
}
