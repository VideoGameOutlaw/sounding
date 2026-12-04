// Package zone holds zone data and reads and writes master files
// (RFC 1035 section 5, with RFC 3597 generic syntax).
package zone

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/VideoGameOutlaw/sounding/dns"
)

// Node is every RRset owned by one name.
type Node struct {
	Name dns.Name
	Sets map[dns.Type][]dns.RR
}

// Zone is the data of one zone. It is safe for concurrent use.
type Zone struct {
	Origin dns.Name

	mu     sync.RWMutex
	nodes  map[dns.Name]*Node // key: lower-cased name
	sorted []dns.Name         // canonical order, nil when stale
	exists map[dns.Name]bool  // names and empty non-terminals, nil when stale
}

// New returns an empty zone.
func New(origin dns.Name) *Zone {
	return &Zone{Origin: origin, nodes: map[dns.Name]*Node{}}
}

func key(n dns.Name) dns.Name { return n.Lower() }

// Add inserts a record. A duplicate (same owner, type and RDATA) replaces
// the old one, so RRsets stay sets. It refuses names outside the zone.
func (z *Zone) Add(r dns.RR) error {
	if !r.Name.IsSubdomainOf(z.Origin) {
		return fmt.Errorf("zone: %s is outside %s", r.Name, z.Origin)
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	n := z.nodes[key(r.Name)]
	if n == nil {
		n = &Node{Name: r.Name, Sets: map[dns.Type][]dns.RR{}}
		z.nodes[key(r.Name)] = n
		z.sorted, z.exists = nil, nil
	}
	set := n.Sets[r.Type]
	for i := range set {
		if dns.RDataEqual(set[i].Data, r.Data) {
			set[i] = r
			return nil
		}
	}
	// All records of an RRset share one TTL (RFC 2181 section 5.2).
	if len(set) > 0 && r.Type != dns.TypeRRSIG {
		for i := range set {
			set[i].TTL = r.TTL
		}
	}
	n.Sets[r.Type] = append(set, r)
	return nil
}

// MustAdd adds records and panics on error; for fixed test data.
func (z *Zone) MustAdd(rs ...dns.RR) *Zone {
	for _, r := range rs {
		if err := z.Add(r); err != nil {
			panic(err)
		}
	}
	return z
}

// Delete removes one record and reports whether it was present.
func (z *Zone) Delete(r dns.RR) bool {
	z.mu.Lock()
	defer z.mu.Unlock()
	n := z.nodes[key(r.Name)]
	if n == nil {
		return false
	}
	set := n.Sets[r.Type]
	for i := range set {
		if dns.RDataEqual(set[i].Data, r.Data) {
			n.Sets[r.Type] = slices.Delete(set, i, i+1)
			z.prune(n)
			return true
		}
	}
	return false
}

// DeleteRRset removes a whole RRset; with t == TypeANY every set at name.
func (z *Zone) DeleteRRset(name dns.Name, t dns.Type) int {
	z.mu.Lock()
	defer z.mu.Unlock()
	n := z.nodes[key(name)]
	if n == nil {
		return 0
	}
	c := 0
	for tt, set := range n.Sets {
		if t == dns.TypeANY || tt == t {
			c += len(set)
			delete(n.Sets, tt)
		}
	}
	z.prune(n)
	return c
}

func (z *Zone) prune(n *Node) {
	for t, s := range n.Sets {
		if len(s) == 0 {
			delete(n.Sets, t)
		}
	}
	if len(n.Sets) == 0 {
		delete(z.nodes, key(n.Name))
		z.sorted, z.exists = nil, nil
	}
}

// RRset returns a copy of the records of one type at name.
func (z *Zone) RRset(name dns.Name, t dns.Type) []dns.RR {
	z.mu.RLock()
	defer z.mu.RUnlock()
	if n := z.nodes[key(name)]; n != nil {
		return slices.Clone(n.Sets[t])
	}
	return nil
}

// Node returns a snapshot of the node at name, or nil.
func (z *Zone) Node(name dns.Name) *Node {
	z.mu.RLock()
	defer z.mu.RUnlock()
	n := z.nodes[key(name)]
	if n == nil {
		return nil
	}
	c := &Node{Name: n.Name, Sets: make(map[dns.Type][]dns.RR, len(n.Sets))}
	for t, s := range n.Sets {
		c.Sets[t] = slices.Clone(s)
	}
	return c
}

// Types lists the types present at name, sorted.
func (n *Node) Types() []dns.Type {
	var ts []dns.Type
	for t := range n.Sets {
		ts = append(ts, t)
	}
	slices.Sort(ts)
	return ts
}

// Exists reports whether name owns records or is an empty non-terminal.
func (z *Zone) Exists(name dns.Name) bool {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.exists == nil {
		z.exists = map[dns.Name]bool{}
		for k := range z.nodes {
			for n := k; ; n = n.Parent() {
				if z.exists[n] {
					break
				}
				z.exists[n] = true
				if n.Equal(z.Origin) || n == dns.Root {
					break
				}
			}
		}
	}
	return z.exists[key(name)]
}

// Names returns every owner name in canonical order.
func (z *Zone) Names() []dns.Name {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.sorted == nil {
		z.sorted = make([]dns.Name, 0, len(z.nodes))
		for _, n := range z.nodes {
			z.sorted = append(z.sorted, n.Name)
		}
		slices.SortFunc(z.sorted, dns.Compare)
	}
	return slices.Clone(z.sorted)
}

// Records returns all records in canonical owner order, types ascending.
func (z *Zone) Records() []dns.RR {
	var out []dns.RR
	for _, name := range z.Names() {
		n := z.Node(name)
		if n == nil {
			continue
		}
		for _, t := range n.Types() {
			out = append(out, n.Sets[t]...)
		}
	}
	return out
}

// SOA returns the zone's SOA record.
func (z *Zone) SOA() (dns.RR, bool) {
	s := z.RRset(z.Origin, dns.TypeSOA)
	if len(s) == 0 {
		return dns.RR{}, false
	}
	return s[0], true
}

// Serial returns the SOA serial, or 0.
func (z *Zone) Serial() uint32 {
	if s, ok := z.SOA(); ok {
		return s.Data.(*dns.SOA).Serial
	}
	return 0
}

// Clone copies the zone.
func (z *Zone) Clone() *Zone {
	c := New(z.Origin)
	for _, r := range z.Records() {
		c.MustAdd(r)
	}
	return c
}

// Write prints the zone as a master file.
func (z *Zone) Write(w io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "$ORIGIN %s\n", z.Origin)
	for _, r := range z.Records() {
		b.WriteString(r.String())
		b.WriteByte('\n')
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// String returns the master file form.
func (z *Zone) String() string {
	var b strings.Builder
	_ = z.Write(&b)
	return b.String()
}
