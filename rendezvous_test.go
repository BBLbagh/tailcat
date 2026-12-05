// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tailcat

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/magicsock"
)

func TestDirectOnlyAfterUDPPathLoss(t *testing.T) {
	t.Parallel()
	dm := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	s := &Server{DirectOnly: true, Region: dm.Regions[1], Logf: mkLogger(t, "server")}
	defer s.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	ln, err := s.Listen(ctx, "tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{Server: s.TailcatAddr(), Logf: mkLogger(t, "client")}
	defer c.Close()
	client, err := c.DialTCPPort(ctx, uint16(ln.Addr().(*net.TCPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := ln.(ContextListener).AcceptContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	write := func(conn net.Conn, payload string) {
		t.Helper()
		conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(conn, payload); err != nil {
			t.Fatal(err)
		}
	}
	write(client, "ping")
	write(server, "pong")
	buf := make([]byte, 4)
	for conn, want := range map[net.Conn]string{server: "ping", client: "pong"} {
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != want {
			t.Fatalf("initial read: got %q, %v; want %q", buf, err, want)
		}
	}

	clientSock, serverSock := c.lb.sys.MagicSock.Get(), s.lb.sys.MagicSock.Get()
	// Disable UDP discovery and move both sockets to new ports. Their
	// existing direct endpoints are now unreachable, but DERP stays up.
	clientSock.SetOnlyTCP443(true)
	serverSock.SetOnlyTCP443(true)
	for _, sock := range []*magicsock.Conn{clientSock, serverSock} {
		oldPort := sock.LocalPort()
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		newPort := uint16(udp.LocalAddr().(*net.UDPAddr).Port)
		udp.Close()
		sock.SetPreferredPort(newPort)
		if got := sock.LocalPort(); got == 0 || got == oldPort {
			t.Fatalf("UDP port did not move off %d: got %d", oldPort, got)
		}
	}
	countRelayed := func(sock *magicsock.Conn) *atomic.Int64 {
		count := new(atomic.Int64)
		sock.SetConnectionCounter(func(_ ipproto.Proto, _, dst netip.AddrPort, packets, _ int, recv bool) {
			if !recv && dst.Addr() == tailcfg.DerpMagicIPAddr {
				count.Add(int64(packets))
			}
		})
		return count
	}
	clientRelay, serverRelay := countRelayed(clientSock), countRelayed(serverSock)
	write(client, "lost")
	write(server, "lost")
	deadline := time.Now().Add(2 * time.Second)
	for side, conn := range map[string]net.Conn{"server": server, "client": client} {
		conn.SetReadDeadline(deadline)
		n, err := conn.Read(buf)
		if timeout, ok := err.(net.Error); n != 0 || !ok || !timeout.Timeout() {
			t.Errorf("%s read after direct path loss: got %d bytes, %v; want a timeout", side, n, err)
		}
	}
	if clientRelay.Load() == 0 {
		t.Error("client did not attempt to fall back to DERP")
	}
	if n := serverRelay.Load(); n != 0 {
		t.Errorf("server attempted to send %d tunnel packets over DERP", n)
	}
}
