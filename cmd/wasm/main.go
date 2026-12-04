//go:build js && wasm

// Command wasm runs the lab inside the browser page. It exposes a small
// JSON API on the global object "sounding".
package main

import (
	"encoding/json"
	"net/netip"
	"strings"
	"syscall/js"
	"time"

	"github.com/VideoGameOutlaw/sounding/dns"
	"github.com/VideoGameOutlaw/sounding/lab"
	"github.com/VideoGameOutlaw/sounding/resolver"
)

var (
	world *lab.World
	res   *resolver.Resolver
	names map[netip.Addr]string
)

func reset() {
	world = lab.NewWorld(1)
	res = world.Resolver(1)
	names = world.Net.Names()
}

type step struct {
	Kind   string  `json:"kind"`
	At     float64 `json:"at"`
	Zone   string  `json:"zone"`
	Server string  `json:"server"`
	Host   string  `json:"host"`
	QName  string  `json:"qname"`
	QType  string  `json:"qtype"`
	RTT    float64 `json:"rtt"`
	Note   string  `json:"note"`
	Packet string  `json:"packet"`
	Bytes  int     `json:"bytes"`
}

type link struct {
	Zone   string   `json:"zone"`
	DS     []uint16 `json:"ds"`
	Keys   []uint16 `json:"keys"`
	Status string   `json:"status"`
	Reason string   `json:"reason"`
}

type cacheRow struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Kind   string `json:"kind"`
	TTL    uint32 `json:"ttl"`
	Orig   uint32 `json:"orig"`
	Status string `json:"status"`
	Data   string `json:"data"`
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func cacheRows() []cacheRow {
	now := world.Net.Now()
	var out []cacheRow
	for _, e := range res.Cache.Snapshot() {
		row := cacheRow{Name: strings.ToLower(string(e.Name)), Type: e.Type.String(), Kind: e.Kind, TTL: e.TTLAt(now),
			Orig: uint32(e.Expires.Sub(e.Stored) / time.Second), Status: e.Status.String()}
		if e.Kind == resolver.KindNXDomain {
			row.Type = "(name)"
		}
		if e.Kind == resolver.KindPositive && len(e.RRs) > 0 && e.RRs[0].Data != nil {
			row.Data = dns.RDataString(e.RRs[0].Data)
		}
		out = append(out, row)
	}
	return out
}

func jsonOf(v any) js.Value {
	b, _ := json.Marshal(v)
	return js.ValueOf(string(b))
}

func resolve(_ js.Value, a []js.Value) any {
	name, err := dns.ParseName(strings.TrimSpace(a[0].String()), dns.Root)
	if err != nil {
		return jsonOf(map[string]string{"error": err.Error()})
	}
	t, ok := dns.ParseType(a[1].String())
	if !ok {
		return jsonOf(map[string]string{"error": "unknown type"})
	}
	var o map[string]bool
	_ = json.Unmarshal([]byte(a[2].String()), &o)
	res.Opt.QNameMinimisation = o["qmin"]
	res.Opt.Randomise0x20 = o["x20"]
	res.Opt.AggressiveNSEC = o["aggressive"]
	res.Opt.ServeStale = o["stale"]
	r := res.Resolve(name, t)
	var steps []step
	for _, e := range r.Trace {
		s := step{Kind: e.Kind, At: ms(e.At), Zone: string(e.Zone), QName: string(e.QName), QType: e.QType.String(), RTT: ms(e.RTT), Note: e.Note, Bytes: len(e.Wire)}
		if e.QType == 0 {
			s.QType = ""
		}
		if e.Server.IsValid() {
			s.Server, s.Host = e.Server.String(), names[e.Server]
		}
		if len(e.Wire) > 0 {
			var m dns.Msg
			if m.Unpack(e.Wire) == nil {
				s.Packet = m.String()
			}
		}
		steps = append(steps, s)
	}
	var chain []link
	for _, l := range r.Chain {
		chain = append(chain, link{Zone: string(l.Zone), DS: l.DSTags, Keys: l.KeyTags, Status: l.Status.String(), Reason: l.Reason})
	}
	var ans []string
	for _, rr := range r.Answer {
		rr.Name = rr.Name.Lower()
		ans = append(ans, rr.String())
	}
	expl := resolver.Explain(name, t, r, names)
	return jsonOf(map[string]any{"rcode": r.Rcode.String(), "status": r.Status.String(), "reason": r.Reason,
		"answer": ans, "steps": steps, "chain": chain, "cache": cacheRows(), "queries": r.Queries,
		"stale": r.Stale, "ede": r.EDE, "summary": expl[len(expl)-1], "clock": world.Net.Now().Sub(lab.Start).Seconds()})
}

func advance(_ js.Value, a []js.Value) any {
	world.Net.Advance(time.Duration(a[0].Float()) * time.Second)
	return jsonOf(map[string]any{"cache": cacheRows(), "clock": world.Net.Now().Sub(lab.Start).Seconds()})
}

func setDown(_ js.Value, a []js.Value) any {
	zone := dns.Name(strings.ToLower(a[0].String()))
	for _, h := range world.Net.Hosts() {
		if z := h.Server.Zone(zone); z != nil {
			h.Down = a[1].Bool()
		}
	}
	return nil
}

func attack(_ js.Value, a []js.Value) any {
	d := lab.Defences{RandomPorts: a[0].Bool(), Case0x20: a[1].Bool()}
	r := lab.Kaminsky(d, a[2].Int(), a[3].Int(), uint64(a[4].Int()))
	return jsonOf(map[string]any{"won": r.Won, "races": r.Races, "forged": r.Forged, "rejected": r.Rejected, "theory": r.Theory, "label": r.Defences.String()})
}

func scenarios(js.Value, []js.Value) any {
	var out []map[string]string
	for _, s := range world.Scenarios {
		out = append(out, map[string]string{"title": s.Title, "name": string(s.QName), "type": s.QType.String(), "expect": s.Expect, "about": s.About})
	}
	return jsonOf(out)
}

func main() {
	reset()
	api := js.Global().Get("Object").New()
	api.Set("resolve", js.FuncOf(resolve))
	api.Set("advance", js.FuncOf(advance))
	api.Set("setDown", js.FuncOf(setDown))
	api.Set("attack", js.FuncOf(attack))
	api.Set("scenarios", js.FuncOf(scenarios))
	api.Set("reset", js.FuncOf(func(js.Value, []js.Value) any { reset(); return nil }))
	api.Set("cache", js.FuncOf(func(js.Value, []js.Value) any { return jsonOf(cacheRows()) }))
	js.Global().Set("sounding", api)
	js.Global().Call("dispatchEvent", js.Global().Get("Event").New("sounding-ready"))
	select {}
}
