package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/datehoer/subpool/pkg/redact"
	"github.com/datehoer/subpool/pkg/xlog"
	"github.com/datehoer/subpool/pool"
)

// The watchdog fetches the health-check URL through SubPool's own listener every -wi seconds, the
// path clients take: listener, auth, scheduling and a node. Results are served in /stats. A failed
// probe is fetched again through the pool directly; when that works, the listener is what's broken,
// and after -wf such failures in a row the process exits so that systemd restarts it. When the pool
// fails too (an outage upstream or at the target, or no available node) a restart can't help, so
// it only shows in /stats and /healthz.

type probe struct {
	T   int64  `json:"t"`  // unix seconds
	Ms  int64  `json:"ms"` // -1 when the probe failed
	Err string `json:"err,omitempty"`
}

type watchdog struct {
	mu     sync.Mutex
	probes []probe // oldest first, one day at most
	fails  int     // probes in a row that failed through the listener but not through the pool
}

var wd watchdog

type watchdogSnapshot struct {
	IntervalSec int     `json:"interval_sec"`
	FailLimit   int     `json:"fail_limit"`
	FailsInARow int     `json:"fails_in_a_row"`
	Target      string  `json:"target"`
	Probes      []probe `json:"probes"`
}

func (w *watchdog) snapshot(conf *Config) watchdogSnapshot {
	w.mu.Lock()
	defer w.mu.Unlock()
	return watchdogSnapshot{
		IntervalSec: conf.WatchInterval,
		FailLimit:   conf.WatchFails,
		FailsInARow: w.fails,
		Target:      redact.URL(probeTarget(conf)),
		Probes:      append([]probe{}, w.probes...),
	}
}

// probeTarget is the health-check URL without its #expect options.
func probeTarget(conf *Config) string {
	target := strings.SplitN(conf.Strategy.Check, "#", 2)[0]
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		return "http://www.msftconnecttest.com/connecttest.txt"
	}
	return target
}

// probeClient goes through the first listener. Listeners other than http, socks5 and mixed are
// skipped by dialing through the pool directly.
func probeClient(listen string, hot *pool.HotPool) *http.Client {
	if !strings.Contains(listen, "://") {
		listen = "mixed://" + listen // as glider reads a listen value without a scheme
	}
	u, err := url.Parse(listen)
	if err != nil || (u.Scheme != "http" && u.Scheme != "mixed" && u.Scheme != "socks5") {
		return poolClient(hot)
	}
	host := u.Hostname()
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	scheme := "http"
	if u.Scheme == "socks5" {
		scheme = "socks5"
	}
	proxyURL := &url.URL{Scheme: scheme, User: u.User, Host: net.JoinHostPort(host, u.Port())}
	return &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true, Proxy: http.ProxyURL(proxyURL)},
		Timeout:   15 * time.Second,
	}
}

// poolClient dials through the pool directly, skipping the listener.
func poolClient(hot *pool.HotPool) *http.Client {
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
			c, _, err := hot.Dial(network, addr)
			return c, err
		},
	}
	return &http.Client{Transport: tr, Timeout: 15 * time.Second}
}

func fetch(client *http.Client, target string) error {
	resp, err := client.Get(target)
	if err != nil {
		return err
	}
	resp.Body.Close()
	// 407 is our own auth, 502 a failed dial; either way the path is broken
	if resp.StatusCode == http.StatusProxyAuthRequired || resp.StatusCode >= 500 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func startWatchdog(conf *Config, hot *pool.HotPool) {
	every := time.Duration(conf.WatchInterval) * time.Second
	keep := max(1, int(24*time.Hour/every))
	client := probeClient(conf.Listens[0], hot)
	direct := poolClient(hot)
	target := probeTarget(conf)
	go func() {
		for range time.Tick(every) {
			p := probe{T: time.Now().Unix(), Ms: -1}
			start := time.Now()
			err := fetch(client, target)
			wedged := false
			if err == nil {
				p.Ms = time.Since(start).Milliseconds()
			} else {
				p.Err = redact.Text(err.Error())
				_, avail, _ := hot.Stats()
				wedged = avail > 0 && fetch(direct, target) == nil
			}

			wd.mu.Lock()
			wd.probes = append(wd.probes, p)
			if len(wd.probes) > keep {
				wd.probes = wd.probes[len(wd.probes)-keep:]
			}
			if wedged {
				wd.fails++
			} else {
				wd.fails = 0
			}
			fails := wd.fails
			wd.mu.Unlock()

			switch {
			case err == nil:
			case !wedged:
				xlog.Warnf("[watchdog] probe failed, through the pool too: %s", p.Err)
			default:
				xlog.Warnf("[watchdog] probe failed through the listener but not the pool (%d in a row): %s", fails, p.Err)
				if conf.WatchFails > 0 && fails >= conf.WatchFails {
					xlog.Errorf("[watchdog] the listener failed %d probes in a row while the pool works; exiting for a restart", fails)
					xlog.Close()
					os.Exit(1)
				}
			}
		}
	}()
	xlog.Infof("[watchdog] probing %s every %ds, exit after %d failures (0 = never)", target, conf.WatchInterval, conf.WatchFails)
}

// notifySystemd reports READY=1 and, when the unit sets WatchdogSec, pings at half that period.
// Each ping takes the pool lock first, so a deadlocked pool stops the pings and systemd restarts it.
func notifySystemd(hot *pool.HotPool) {
	sdNotify("READY=1")
	usec, err := strconv.ParseInt(os.Getenv("WATCHDOG_USEC"), 10, 64)
	if err != nil || usec <= 0 {
		return
	}
	go func() {
		for range time.Tick(time.Duration(usec) * time.Microsecond / 2) {
			hot.Stats()
			sdNotify("WATCHDOG=1")
		}
	}()
}

// sdNotify sends one state line to systemd (Type=notify); outside systemd it does nothing.
func sdNotify(state string) {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" {
		return
	}
	conn, err := net.Dial("unixgram", sock)
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = conn.Write([]byte(state))
}
