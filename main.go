package main

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/fatih/color"

	_ "github.com/nadoo/glider/proxy/http"
	_ "github.com/nadoo/glider/proxy/mixed"
	_ "github.com/nadoo/glider/proxy/obfs"
	_ "github.com/nadoo/glider/proxy/socks5"
	_ "github.com/nadoo/glider/proxy/ss"
	_ "github.com/nadoo/glider/proxy/ssr"
	_ "github.com/nadoo/glider/proxy/tls"
	_ "github.com/nadoo/glider/proxy/trojan"
	_ "github.com/nadoo/glider/proxy/vless"
	_ "github.com/nadoo/glider/proxy/vmess"
	_ "github.com/nadoo/glider/proxy/ws"

	_ "github.com/datehoer/subpool/proxy/https"
	_ "github.com/datehoer/subpool/proxy/hy2"
	"github.com/datehoer/subpool/proxy/local"
	_ "github.com/datehoer/subpool/proxy/reality"
	_ "github.com/datehoer/subpool/proxy/ss2022"

	"github.com/datehoer/subpool/pkg/xlog"
	"github.com/datehoer/subpool/pool"
	"github.com/datehoer/subpool/subscribe"
)

var version = "0.0.1"

func main() {
	// early flags that should not require full config
	for _, a := range os.Args[1:] {
		if a == "-version" || a == "--version" {
			fmt.Printf("subpool %s\n", version)
			return
		}
	}

	color.New(color.FgHiCyan).Printf(banner+"\n", version)

	conf := parseConfig()
	defer xlog.Close()

	hot := pool.New(conf.Strategy)
	hot.SetDialRetries(conf.DialRetries)
	hot.SetAccessLog(conf.AccessLog)
	defer hot.Close()

	if err := reload(hot, conf); err != nil {
		xlog.Errorf("startup failed: %v", err)
		os.Exit(1)
	}

	for _, listen := range conf.Listens {
		if err := local.ListenAndServe(listen, hot); err != nil {
			xlog.Errorf("listen %q: %v", listen, err)
			os.Exit(1)
		}
	}

	if conf.StatsAddr != "" {
		startStatsServer(conf.StatsAddr, hot, conf)
	}
	if conf.WatchInterval > 0 {
		startWatchdog(conf, hot)
	}
	notifySystemd()

	if conf.RefreshInterval > 0 {
		go func() {
			t := time.NewTicker(time.Duration(conf.RefreshInterval) * time.Second)
			defer t.Stop()
			for range t.C {
				if err := reload(hot, conf); err != nil {
					xlog.Warnf("[subscribe] refresh failed: %v", err)
					continue
				}
				total, avail, gen := hot.Stats()
				xlog.Infof("[subscribe] refreshed ok gen=%d total=%d available=%d", gen, total, avail)
			}
		}()
		xlog.Infof("[subscribe] auto-refresh every %ds", conf.RefreshInterval)
	} else {
		xlog.Infof("[subscribe] auto-refresh disabled (-ri 0)")
	}

	xlog.Infof("[main] subpool %s ready level=%s access-log=%v", version, conf.LogLevel, conf.AccessLog)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	xlog.Infof("[main] shutting down (%v)", sig)
}

// lastLoad is what each subscription gave at the previous reload; reloads run one at a time.
var lastLoad []subscribe.Loaded

func reload(hot *pool.HotPool, conf *Config) (err error) {
	_, each, err := subscribe.LoadAll(conf.SubURLs, conf.SubFiles, lastLoad)
	defer func() {
		total, _, _ := hot.Stats()
		noteRefresh(total, each, conf, err)
	}()
	if err != nil {
		return err
	}
	batches := make([]pool.SourceBatch, len(each))
	for i, l := range each {
		batches[i].Forwards = l.Forwards
		if i < len(lastLoad) {
			batches[i].Previous = lastLoad[i].Forwards
		}
	}
	err = hot.SwapSources(batches)
	for i, b := range batches {
		each[i].Forwards = b.Forwards
		if b.Retained {
			each[i].Quota = lastLoad[i].Quota
		}
		if b.Rejected > 0 && (b.Retained || len(b.Forwards) == 0) {
			each[i].Err = errors.New("no usable forwarders after validation")
		}
		if each[i].Err != nil {
			xlog.Warnf("[subscribe] source %d failed (kept %d nodes)", i+1, len(b.Forwards))
		}
	}
	if err != nil {
		return err
	}
	// Advance only after publication. Failed sources already carry their
	// last accepted nodes and quota alongside this refresh's error.
	lastLoad = each
	return nil
}
