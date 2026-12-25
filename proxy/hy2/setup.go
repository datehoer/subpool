package hy2

import (
	"context"
	"errors"
	"net"
	"strconv"

	"github.com/apernet/hysteria/core/v2/client"
)

type setupFactory struct {
	ctx  context.Context
	base client.ConnFactory
	stop func() bool
}

func (f *setupFactory) New(addr net.Addr) (net.PacketConn, error) {
	if err := f.ctx.Err(); err != nil {
		return nil, err
	}
	var conn net.PacketConn
	var err error
	if f.base == nil {
		conn, err = net.ListenUDP("udp", nil)
	} else {
		conn, err = f.base.New(addr)
	}
	if err != nil {
		return nil, err
	}
	f.stop = context.AfterFunc(f.ctx, func() { conn.Close() })
	return conn, nil
}

func resolveUDP(ctx context.Context, addr string) (*net.UDPAddr, error) {
	host, p, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil || port == 0 {
		return nil, errors.New("invalid UDP port")
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("no UDP address")
	}
	// Preserve ResolveUDPAddr's IPv4 preference on dual-stack names.
	ip := ips[0]
	for _, candidate := range ips {
		if candidate.IP.To4() != nil {
			ip = candidate
			break
		}
	}
	return &net.UDPAddr{IP: ip.IP, Port: int(port), Zone: ip.Zone}, nil
}
