// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tailcat

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"time"

	"go4.org/mem"
	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/disco"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/dnscache"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/util/backoff"
)

// stunOnlyMap lets magicsock discover its public UDP endpoints without
// allowing it to dial any of the region's relays.
func stunOnlyMap(dm *tailcfg.DERPMap) *tailcfg.DERPMap {
	dm = dm.Clone()
	for _, region := range dm.Regions {
		for _, node := range region.Nodes {
			node.STUNOnly = true
		}
	}
	return dm
}

func (b *locoBackend) newRendezvousClient(region *tailcfg.DERPRegion) *derphttp.Client {
	c := derphttp.NewRegionClient(b.priv, b.logf, b.sys.NetMon.Get(), func() *tailcfg.DERPRegion { return region })
	c.AppName = "tailcat-server"
	c.HealthTracker = b.sys.HealthTracker.Get()
	c.DNSCache = dnscache.Get()
	c.NotePreferred(true)
	c.SetCanAckPings(true)
	return c
}

func (b *locoBackend) sendDiscoveryPacket(dst key.NodePublic, regionID tailcfg.DERPRegionID, pkt []byte) error {
	if b.rendezvous != nil {
		return b.rendezvous.Send(dst, pkt)
	}
	_, err := b.sys.MagicSock.Get().SendDERPPacketTo(dst, regionID, pkt)
	return err
}

// startRendezvous handles peer registration and authenticated endpoint
// advertisements on a separate DERP client. There is no path from that
// connection into the WireGuard packet receiver, including during UDP loss.
func (b *locoBackend) startRendezvous() {
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	b.stopRendezvous = func() {
		cancel()
		b.rendezvous.Close()
		workers.Wait()
	}
	regionID := b.derpRegionID()
	mc := b.sys.MagicSock.Get()
	workers.Go(func() {
		retry := backoff.NewBackoff("tailcat rendezvous", b.logf, 5*time.Second)
		for ctx.Err() == nil {
			msg, err := b.rendezvous.Recv()
			retry.BackOff(ctx, err)
			if err != nil {
				continue
			}
			switch m := msg.(type) {
			case derp.ServerInfoMessage:
				mc.ReSTUN("tailcat rendezvous connected")
			case derp.ReceivedPacket:
				if !b.onDERPRecv(regionID, m.Source, m.Data) {
					b.onEndpointAdvertisement(m.Source, m.Data)
				}
			case derp.PingMessage:
				if err := b.rendezvous.SendPong([8]byte(m)); err != nil {
					b.logf("rendezvous pong: %v", err)
				}
			}
		}
	})
	// Without a home DERP, magicsock won't schedule periodic STUN. Keep the
	// public endpoints fresh so clients can punch through the server's NAT.
	workers.Go(func() {
		ticker := time.NewTicker(25 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				mc.ReSTUN("tailcat periodic endpoint discovery")
			}
		}
	})
}

// onEndpointAdvertisement adds the endpoints from a known client's
// CallMeMaybe to magicsock as UDP candidates and immediately probes them.
func (b *locoBackend) onEndpointAdvertisement(src key.NodePublic, pkt []byte) {
	discoSrc, ok := disco.Source(pkt)
	if !ok {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.clients[src]
	if p == nil || p.DiscoKey != key.DiscoPublicFromRaw32(mem.B(discoSrc)) {
		return
	}
	shared := discoPrivateForNode(b.priv).Shared(p.DiscoKey)
	cleartext, ok := shared.Open(pkt[len(disco.Magic)+len(discoSrc):])
	if !ok {
		return
	}
	msg, err := disco.Parse(cleartext)
	if err != nil {
		return
	}
	cmm, ok := msg.(*disco.CallMeMaybe)
	if !ok {
		return
	}
	endpoints := slices.DeleteFunc(cmm.MyNumber, func(ep netip.AddrPort) bool {
		return ep.Port() == 0 || ep.Addr().IsUnspecified() || ep.Addr().IsMulticast() ||
			ep.Addr().IsLinkLocalUnicast() || ep.Addr() == tailcfg.DerpMagicIPAddr
	})
	if !slices.Equal(p.Endpoints, endpoints) {
		p = p.Clone()
		p.Endpoints = endpoints
		b.clients[src] = p
		b.setNetworkMapLocked()
	}
	b.sys.MagicSock.Get().Ping(p.View(), new(ipnstate.PingResult), 0, func(*ipnstate.PingResult) {})
}
