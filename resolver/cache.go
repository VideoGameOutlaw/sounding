package resolver

import (
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/VideoGameOutlaw/sounding/dns"
	"github.com/VideoGameOutlaw/sounding/dnssec"
)

// Entry kinds.
const (
	KindPositive = "positive"
	KindNXDomain = "nxdomain"
	KindNoData   = "nodata"
)

// Entry is one cached RRset or negative answer.
type Entry struct {
	Name    dns.Name
	Type    dns.Type
	Kind    string
	RRs     []dns.RR // for negative entries: SOA and proof records
	Status  dnssec.Status
	Stored  time.Time
	Expires time.Time
	Trusted int // RFC 2181 5.4.1 ranking: 1 glue/additional, 2 authority, 3 answer
}

// TTLAt is the remaining TTL at now (0 once expired).
func (e *Entry) TTLAt(now time.Time) uint32 {
	if !now.Before(e.Expires) {
		return 0
	}
	return uint32(e.Expires.Sub(now) / time.Second)
}

// Cache stores RRsets with TTL decay, negative answers (RFC 2308), stale
// entries for serve-stale (RFC 8767) and validated NSEC records for
// aggressive negative caching (RFC 8198).
type Cache struct {
	MaxEntries int
	StaleFor   time.Duration // how long expired data stays usable as stale

	mu      sync.Mutex
	entries map[string]*Entry
	nsec    map[dns.Name][]nsecEntry // zone -> validated NSEC records
	hits    int
	misses  int
}

// NewCache returns a cache holding at most max entries.
func NewCache(max int) *Cache {
	return &Cache{MaxEntries: max, StaleFor: 24 * time.Hour, entries: map[string]*Entry{}, nsec: map[dns.Name][]nsecEntry{}}
}

func ckey(n dns.Name, t dns.Type) string { return string(n.Lower()) + "/" + t.String() }

// Put stores an entry; a lower-ranked entry never replaces a live
// higher-ranked one (RFC 2181 section 5.4.1).
func (c *Cache) Put(e *Entry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := ckey(e.Name, e.Type)
	if e.Kind == KindNXDomain {
		k = ckey(e.Name, dns.TypeNone)
	}
	if old := c.entries[k]; old != nil && old.Trusted > e.Trusted && e.Stored.Before(old.Expires) {
		return
	}
	c.entries[k] = e
	if len(c.entries) > c.MaxEntries {
		c.evict(e.Stored)
	}
}

// evict drops expired entries, then the soonest-expiring ones.
func (c *Cache) evict(now time.Time) {
	for k, e := range c.entries {
		if now.After(e.Expires.Add(c.StaleFor)) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) <= c.MaxEntries {
		return
	}
	type kv struct {
		k string
		t time.Time
	}
	var all []kv
	for k, e := range c.entries {
		all = append(all, kv{k, e.Expires})
	}
	// Ties are broken by key so eviction does not depend on map order.
	sort.Slice(all, func(i, j int) bool {
		if !all[i].t.Equal(all[j].t) {
			return all[i].t.Before(all[j].t)
		}
		return all[i].k < all[j].k
	})
	for _, x := range all[:len(all)-c.MaxEntries] {
		delete(c.entries, x.k)
	}
}

// Get returns a live entry for name/type (or a cached NXDOMAIN for the
// name), with TTLs decayed to now.
func (c *Cache) Get(n dns.Name, t dns.Type, now time.Time) *Entry {
	return c.get(n, t, now, false)
}

// GetStale also returns entries expired less than StaleFor ago.
func (c *Cache) GetStale(n dns.Name, t dns.Type, now time.Time) *Entry {
	return c.get(n, t, now, true)
}

func (c *Cache) get(n dns.Name, t dns.Type, now time.Time, stale bool) *Entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, k := range []string{ckey(n, t), ckey(n, dns.TypeNone)} {
		e := c.entries[k]
		if e == nil {
			continue
		}
		live := now.Before(e.Expires)
		if !live && !(stale && now.Before(e.Expires.Add(c.StaleFor))) {
			continue
		}
		if !stale {
			c.hits++
		}
		out := *e
		out.RRs = slices.Clone(e.RRs)
		ttl := e.TTLAt(now)
		if !live {
			ttl = 30 // RFC 8767 recommends 30 seconds for stale answers
		}
		for i := range out.RRs {
			out.RRs[i].TTL = ttl
		}
		return &out
	}
	if !stale {
		c.misses++
	}
	return nil
}

type nsecEntry struct {
	rr      dns.RR
	expires time.Time
}

// PutNSEC remembers validated NSEC records of a zone (RFC 8198).
func (c *Cache) PutNSEC(zone dns.Name, rs []dns.RR, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cur := c.nsec[zone.Lower()]
	for _, r := range rs {
		if r.Type != dns.TypeNSEC {
			continue
		}
		e := nsecEntry{rr: r, expires: now.Add(time.Duration(r.TTL) * time.Second)}
		replaced := false
		for i := range cur {
			if cur[i].rr.Name.Equal(r.Name) {
				cur[i], replaced = e, true
			}
		}
		if !replaced {
			cur = append(cur, e)
		}
	}
	c.nsec[zone.Lower()] = cur
}

// NSECs returns the unexpired validated NSEC records cached for zone.
func (c *Cache) NSECs(zone dns.Name, now time.Time) []dns.RR {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []dns.RR
	for _, e := range c.nsec[zone.Lower()] {
		if now.Before(e.expires) {
			out = append(out, e.rr)
		}
	}
	return out
}

// Stats reports hits and misses of Get.
func (c *Cache) Stats() (hits, misses int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses
}

// Snapshot lists every entry, soonest expiry first.
func (c *Cache) Snapshot() []Entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Entry
	for _, e := range c.entries {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Expires.Equal(out[j].Expires) {
			return out[i].Expires.Before(out[j].Expires)
		}
		return ckey(out[i].Name, out[i].Type) < ckey(out[j].Name, out[j].Type)
	})
	return out
}

// Len is the number of entries.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
