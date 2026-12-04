// Package lab is an in-memory internet for studying DNS: authoritative
// servers on simulated addresses with latency, loss, partitions and
// deliberate misconfigurations, a virtual clock, and an attacker hook for
// cache poisoning races. Nothing here touches a real network.
package lab

import (
	"math/rand/v2"
	"net/netip"
	"time"

	"github.com/VideoGameOutlaw/sounding/auth"
	"github.com/VideoGameOutlaw/sounding/resolver"
)

// Host is a simulated authoritative server.
type Host struct {
	Name    string
	Addr    netip.Addr
	Server  *auth.Server
	Latency time.Duration // one way
	Loss    float64       // probability a query is lost
	Down    bool
}

// Forger produces forged datagrams racing the genuine reply. window is the
// time before the genuine reply arrives.
type Forger func(server netip.Addr, query []byte, window time.Duration) []resolver.Datagram

// Network connects a resolver to hosts. Its clock only moves when packets
// travel or when Advance is called, so runs are reproducible.
type Network struct {
	Timeout     time.Duration
	Partitioned map[netip.Addr]bool
	Forge       Forger
	Client      netip.Addr
	Packets     int

	now   time.Time
	hosts map[netip.Addr]*Host
	rng   *rand.Rand
}

// NewNetwork starts the clock at start; seed fixes loss and jitter.
func NewNetwork(start time.Time, seed uint64) *Network {
	return &Network{Timeout: 800 * time.Millisecond, Partitioned: map[netip.Addr]bool{}, Client: netip.MustParseAddr("100.64.0.53"),
		now: start, hosts: map[netip.Addr]*Host{}, rng: rand.New(rand.NewPCG(seed, 99))}
}

// Add attaches a host.
func (n *Network) Add(h *Host) { n.hosts[h.Addr] = h }

// Host returns the host at addr.
func (n *Network) Host(a netip.Addr) *Host { return n.hosts[a] }

// Hosts lists every host.
func (n *Network) Hosts() []*Host {
	var out []*Host
	for _, h := range n.hosts {
		out = append(out, h)
	}
	return out
}

// Now is the virtual time.
func (n *Network) Now() time.Time { return n.now }

// Advance moves the virtual clock forward.
func (n *Network) Advance(d time.Duration) { n.now = n.now.Add(d) }

// Exchange delivers a query and returns what arrives back.
func (n *Network) Exchange(port uint16, server netip.Addr, query []byte, tcp bool) ([]resolver.Datagram, time.Duration, error) {
	n.Packets++
	h := n.hosts[server]
	if h == nil || h.Down || n.Partitioned[server] || !tcp && h.Loss > 0 && n.rng.Float64() < h.Loss {
		n.now = n.now.Add(n.Timeout)
		return nil, n.Timeout, resolver.ErrTimeout
	}
	jitter := time.Duration(n.rng.IntN(int(h.Latency/10) + 1))
	rtt := 2*h.Latency + jitter
	if tcp {
		rtt += 2 * h.Latency // handshake
	}
	var out []resolver.Datagram
	if n.Forge != nil && !tcp {
		out = append(out, n.Forge(server, query, rtt)...)
	}
	for _, b := range h.Server.Handle(query, n.Client, tcp) {
		out = append(out, resolver.Datagram{Data: b, From: server, Port: port})
	}
	n.now = n.now.Add(rtt)
	if len(out) == 0 {
		return nil, rtt, resolver.ErrTimeout
	}
	return out, rtt, nil
}

// Names maps addresses to host names, for display.
func (n *Network) Names() map[netip.Addr]string {
	m := map[netip.Addr]string{}
	for a, h := range n.hosts {
		m[a] = h.Name
	}
	return m
}
