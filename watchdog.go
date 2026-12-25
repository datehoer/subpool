package main

import (
	"context"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nadoo/glider/proxy"

	"github.com/datehoer/subpool/pkg/redact"
	"github.com/datehoer/subpool/pkg/xlog"
	"github.com/datehoer/subpool/pool"
)

// The watchdog runs the node health check (-c) through SubPool's own listener every -wi seconds, the
// path clients take: listener, auth, scheduling and a node. Results are served in /stats. A failed
// probe is run again through the pool directly; when that passes, the listener is what's broken,
// and after -wf such failures in a row the process exits so that systemd restarts it. When the pool
// fails too (an outage upstream or at the target, or no available node) a restart can't help, so
// it only shows in /stats and /healthz. With -c disable there is nothing to run, so it's off.

type probe struct {
	T   int64  `json:"t"`  // unix seconds
	Ms  int64  `json:"ms"` // -1 when the probe failed
	Err string `json:"err,omitempty"`
}

type watchdog struct {
	mu       sync.Mutex
	interval int     // seconds between probes; 0 while off
	probes   []probe // oldest first, one day at most
	fails    int     // probes in a row that failed through the listener but not through the pool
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
		IntervalSec: w.interval,
		FailLimit:   conf.WatchFails,
		FailsInARow: w.fails,
		Target:      checkTarget(conf),
		Probes:      append([]probe{}, w.probes...),
	}
}

// checkTarget is -c as /stats shows it: the origin, without options.
func checkTarget(conf *Config) string {
	return redact.URL(strings.SplitN(conf.Strategy.Check, "#", 2)[0])
}

// listenerDial dials through the listener the way clients do, or returns nil for listeners other
// than http, socks5 and mixed. Its connections expire after timeout, in case the listener accepts
// but never answers.
func listenerDial(listen string, timeout time.Duration) func(network, addr string) (net.Conn, error) {
	if !strings.Contains(listen, "://") {
		listen = "mixed://" + listen // as glider reads a listen value without a scheme
	}
	u, err := url.Parse(listen)
	if err != nil || (u.Scheme != "http" && u.Scheme != "mixed" && u.Scheme != "socks5") {
		return nil
	}
	host := u.Hostname()
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	scheme := "http"
	if u.Scheme == "socks5" {
		scheme = "socks5"
	}
	direct, err := proxy.NewDirect("", timeout, timeout)
	if err != nil {
		return nil
	}
	d, err := proxy.DialerFromURL((&url.URL{Scheme: scheme, User: u.User, Host: net.JoinHostPort(host, u.Port())}).String(), direct)
	if err != nil {
		return nil
	}
	return d.Dial
}

func startWatchdog(conf *Config, hot *pool.HotPool) {
	check := hot.Checker()
	if check == nil {
		xlog.Infof("[watchdog] off: -c disables the health check it runs")
		return
	}
	wd.mu.Lock()
	wd.interval = conf.WatchInterval
	wd.mu.Unlock()
	every := time.Duration(conf.WatchInterval) * time.Second
	keep := max(1, int(24*time.Hour/every))
	viaPool := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, _, err := hot.DialContext(ctx, network, addr)
		return c, err
	}
	timeout := time.Duration(conf.Strategy.CheckTimeout) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	viaListener := viaPool
	if dial := listenerDial(conf.Listens[0], timeout); dial != nil {
		viaListener = func(_ context.Context, network, addr string) (net.Conn, error) { return dial(network, addr) }
	}
	go func() {
		for range time.Tick(every) {
			p := probe{T: time.Now().Unix(), Ms: -1}
			took, err := hot.Probe(context.Background(), viaListener)
			if err != nil { // a slow node fails one try; a stuck listener fails every one
				took, err = hot.Probe(context.Background(), viaListener)
			}
			wedged := false
			if err == nil {
				p.Ms = took.Milliseconds()
			} else {
				p.Err = redact.Text(err.Error())
				if _, avail, _ := hot.Stats(); avail > 0 {
					_, err := hot.Probe(context.Background(), viaPool)
					wedged = err == nil
				}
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
	xlog.Infof("[watchdog] probing %s every %ds, exit after %d failures (0 = never)", checkTarget(conf), conf.WatchInterval, conf.WatchFails)
}

// notifySystemd reports READY=1 and, when the unit sets WatchdogSec, pings at half that period.
func notifySystemd() {
	sdNotify("READY=1")
	usec, err := strconv.ParseInt(os.Getenv("WATCHDOG_USEC"), 10, 64)
	if err != nil || usec <= 0 {
		return
	}
	go func() {
		for range time.Tick(time.Duration(usec) * time.Microsecond / 2) {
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
