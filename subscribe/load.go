package subscribe

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// UserAgent is sent with every subscription request. Panels pick the format by it: a Clash Meta
// client gets the mihomo config with vless, hysteria2 and REALITY nodes; plain Clash gets only what
// the old Clash core can dial, sometimes just placeholder nodes.
var UserAgent = "ClashMetaForAndroid/2.11.5.Meta"

// Source describes one subscription origin.
type Source struct {
	// Kind: "url" or "file"
	Kind string
	// Path is URL or local file path
	Path string
}

// Loaded is what one source gave at a load.
type Loaded struct {
	Forwards []string
	Quota    *Quota // nil unless the panel sent one
	Err      error
	Took     time.Duration
}

// Quota is a subscription's traffic in bytes and its expiry in Unix seconds (0: never), from the
// subscription-userinfo header panels send.
type Quota struct {
	Upload   int64 `json:"upload"`
	Download int64 `json:"download"`
	Total    int64 `json:"total"`
	Expire   int64 `json:"expire,omitempty"`
}

func parseQuota(h string) *Quota {
	if h == "" {
		return nil
	}
	q := &Quota{}
	for _, kv := range strings.Split(h, ";") {
		k, v, _ := strings.Cut(kv, "=")
		n, _ := strconv.ParseFloat(strings.TrimSpace(v), 64) // some panels write 1.5E10
		switch strings.TrimSpace(strings.ToLower(k)) {
		case "upload":
			q.Upload = int64(n)
		case "download":
			q.Download = int64(n)
		case "total":
			q.Total = int64(n)
		case "expire":
			q.Expire = int64(n)
		}
	}
	return q
}

// LoadAll loads all sources, auto-detects v2rayN base64 list vs Clash YAML,
// and returns unique glider forward URLs, plus what each source gave (URLs first, then files).
// prev is the previous load of the same sources: a source that fails keeps the nodes it gave then.
func LoadAll(urls, files []string, prev []Loaded) ([]string, []Loaded, error) {
	var sources []Source
	for _, u := range urls {
		sources = append(sources, Source{Kind: "url", Path: u})
	}
	for _, f := range files {
		sources = append(sources, Source{Kind: "file", Path: f})
	}
	return LoadSources(sources, prev)
}

// LoadSources loads and converts multiple subscription sources at once. A failing source keeps the
// nodes it gave in prev, so one failed fetch doesn't drop them (and cut their connections); its Err
// stays set.
func LoadSources(sources []Source, prev []Loaded) ([]string, []Loaded, error) {
	each := make([]Loaded, len(sources))
	var wg sync.WaitGroup
	for i, s := range sources {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			nodes, quota, err := LoadSource(s)
			each[i] = Loaded{Forwards: nodes, Quota: quota, Err: err, Took: time.Since(start)}
		}()
	}
	wg.Wait()

	var all []string
	var lastErr error
	for i := range each {
		if each[i].Err != nil {
			lastErr = each[i].Err
			if i < len(prev) {
				each[i].Forwards, each[i].Quota = prev[i].Forwards, prev[i].Quota
			}
		}
		all = append(all, each[i].Forwards...)
	}
	all = uniqueStrings(all)
	if len(all) == 0 {
		if lastErr != nil {
			return nil, each, lastErr
		}
		return nil, each, fmt.Errorf("no valid nodes from subscriptions")
	}
	return all, each, nil
}

// LoadSource loads one URL or file and converts to glider forwards, with the URL's quota.
func LoadSource(s Source) ([]string, *Quota, error) {
	var raw string
	var quota *Quota
	var err error
	switch s.Kind {
	case "url":
		raw, quota, err = fetchURL(s.Path)
	case "file":
		b, e := os.ReadFile(s.Path)
		raw, err = string(b), e
		if err != nil {
			return nil, nil, fmt.Errorf("无法读取文件: %v", err)
		}
	default:
		return nil, nil, fmt.Errorf("unknown source kind %q", s.Kind)
	}
	if err != nil {
		return nil, nil, err
	}
	fwds, err := ParseAndConvert(raw)
	return fwds, quota, err
}

// ParseAndConvert auto-detects subscription format and returns glider URLs.
func ParseAndConvert(content string) ([]string, error) {
	content = strings.TrimSpace(content)
	if content == "" {
		return nil, fmt.Errorf("empty subscription content")
	}

	// 1) Clash YAML (plain text)
	if LooksLikeClash(content) {
		fwds, err := ParseClashYAML([]byte(content))
		if err == nil && len(fwds) > 0 {
			return fwds, nil
		}
		// clearly a Clash doc (has proxies:) — surface real error, don't pretend base64
		if strings.Contains(strings.ToLower(content), "proxies:") {
			if err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("clash yaml: parsed but no usable nodes")
		}
		// otherwise fall through — might be false positive
	}

	// 2) v2rayN base64 list or plain URI list
	lines, err := decodeSubscription(content)
	if err != nil {
		// 3) base64-encoded Clash YAML (some panels do this)
		if decoded, derr := tryBase64Decode(content); derr == nil && LooksLikeClash(decoded) {
			return ParseClashYAML([]byte(decoded))
		}
		return nil, err
	}

	var out []string
	for _, line := range lines {
		fwd, cerr := FormatConvert(line)
		if cerr != nil || fwd == "" {
			continue
		}
		out = append(out, fwd)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("不是标准的机场订阅链接文件！")
	}
	return out, nil
}

func fetchURL(url string) (string, *Quota, error) {
	client := &http.Client{Timeout: 45 * time.Second}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return "", nil, fmt.Errorf("链接请求失败！%w", err)
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, fmt.Errorf("链接请求失败！%w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", nil, fmt.Errorf("链接请求失败！HTTP %d", resp.StatusCode)
	}
	const maxBody = 32 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return "", nil, err
	}
	if len(body) > maxBody {
		return "", nil, fmt.Errorf("subscription exceeds %d bytes", maxBody)
	}
	return string(body), parseQuota(resp.Header.Get("Subscription-Userinfo")), nil
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	var out []string
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
