# Sounding

Sounding is a DNS toolkit in Go, written from the wire format up: an authoritative server, an iterative validating resolver, DNSSEC signing and validation, and an in-memory internet for studying how DNS behaves when things go wrong.

**[Open the live demo](https://videogameoutlaw.github.io/sounding/)**

![The browser lab: a resolution drawn as soundings on a depth chart, the decoded packet log, the chain of trust, the ageing cache and a poisoning race](docs/screenshot.png)

> Built by Claude Opus 5.5, published as an experiment.

It is for study. It is not a production resolver or server, and it has never been exposed to real internet traffic.

## Features

- **Wire format.** Message codec with name compression and strict decompression (pointers must point backwards, bounded hops), EDNS(0) with cookies, client subnet, padding and extended errors, and the record types A, AAAA, NS, CNAME, DNAME, PTR, SOA, MX, TXT, SRV, NAPTR, CAA, SVCB, HTTPS, TLSA, SSHFP, DS, DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM, TSIG and OPT. Unknown types use the RFC 3597 `TYPEnnn` / `\# len hex` forms, and the generic form of known types converts back to the typed form.
- **Master files.** `$ORIGIN`, `$TTL`, `$INCLUDE` (confined to an `fs.FS`, depth limited), parentheses, comments, escapes, BIND TTL units, and a printer whose output parses back to the same zone.
- **Authoritative server.** RFC 1034 lookup with wildcards (RFC 4592), DNAME (RFC 6672), referrals with glue, NXDOMAIN versus NODATA, DNSSEC proofs when DO is set, minimal responses, truncation and TCP fallback, AXFR and IXFR from a journal, NOTIFY, RFC 2136 dynamic UPDATE authenticated with TSIG (HMAC-SHA256), server cookies and response rate limiting with slip. It listens on UDP, TCP, DNS over TLS and DNS over HTTPS with a throwaway test CA.
- **DNSSEC.** Signing with Ed25519 and ECDSA P-256 (RSA/SHA-256 too, mainly to test verification), NSEC and NSEC3 chains including opt-out, DS digests, and a validator covering positive, wildcard, NXDOMAIN, NODATA, empty non-terminal and opt-out cases with secure, insecure, bogus and indeterminate results. A rollover checker compares ZSK pre-publish, KSK double-signature and a naive swap against every cache age a resolver could hold.
- **Resolver.** Iterative resolution from a root trust anchor, QNAME minimisation, TTL decay, negative caching, serve-stale, aggressive use of cached NSEC (RFC 8198), server choice by smoothed RTT, retries, lame-server handling, CNAME loop and query-budget limits, and anti-spoofing: random IDs, random source ports, 0x20 case checks and bailiwick rules.
- **Lab.** An in-memory internet with a virtual clock, latency, loss, partitions and misconfigured zones (lame delegation, half-lame, glue pointing at the wrong host, altered signature, expired signatures, DS mismatch, opt-out and unsigned delegations). A trace explainer prints why a name resolved the way it did, and a Kaminsky-style campaign measures how often forged answers win.
- **Browser page.** The lab compiled to WebAssembly: type a name and watch the resolver sound its way down the tree with each packet decoded, the chain of trust with the broken link marked, the cache ageing on a virtual clock, and the poisoning race.

## How it works

**Codec.** Each record type is a Go struct whose fields carry tags such as `name,compress,canon`, `u16` or `bitmap`. One reflection-driven routine packs, unpacks, prints and parses every type from those tags, so a new type is a struct definition. The `canon` flag lower-cases names for the DNSSEC canonical form (RFC 4034 section 6.2). Compression keeps a map from lower-cased suffix to offset.

**Answering.** The server walks from the zone apex towards the query name. A non-apex NS set is a cut (a referral, except for DS at the cut, which the parent answers). A DNAME above the name rewrites it and synthesises a CNAME. If the name has no node, it may still exist as an empty non-terminal (NODATA); otherwise the closest encloser is the longest existing ancestor, and `*.<closest encloser>` is the only wildcard that can match. With DO set, the server adds the NSEC or NSEC3 records that prove each negative or wildcard step: for NSEC3 that is the closest encloser proof of RFC 5155 section 7.2.1 (a matching record for the encloser, a covering one for the next closer name, and one for the wildcard).

**Validating.** A response is grouped into RRsets; every RRset from the zone being validated must verify against that zone's DNSKEYs, which were authenticated earlier by a DS from the parent. A CNAME without a signature is accepted only if it is exactly the synthesis of a verified DNAME. The denial checks follow the RFC text closely: an NSEC covers a name if it sorts strictly between owner and next, but not if the next name is below the query name (then the query name is an empty non-terminal) and not if the NSEC belongs to a delegation or DNAME above it. In an opt-out span a covering NSEC3 proves nothing, so such answers come out insecure, not secure.

**Resolving.** The resolver keeps a table of zone cuts it has learned, each with servers, DNSSEC state, DS and keys. It starts at the deepest known cut, asks one more label at a time when minimising, and accepts a referral only if it leads strictly downwards and towards the name. A reply is accepted only if it comes from the server asked, to the port used, with the same ID and the question in the exact letter case sent. Everything else counts as a spoof.

**The lab network.** `lab.Network` delivers queries to `auth.Server.Handle` in process and advances a virtual clock by the round-trip time, so runs are reproducible and a full resolution takes well under a millisecond of real time. Forged datagrams from the attacker hook arrive before the genuine reply.

More detail, with the list of RFC sections each test table comes from, is in [docs/DESIGN.md](docs/DESIGN.md).

## Usage

```sh
go build -o sounding ./cmd/sounding

# Serve a zone on loopback over all four transports and query it.
./sounding serve -zone examples/example.zone -origin example. \
    -udp 127.0.0.1:15353 -tcp 127.0.0.1:15353 -tls 127.0.0.1:15853 -https 127.0.0.1:15443
./sounding dig @127.0.0.1:15353 www.example AAAA
./sounding dig -net https -insecure @127.0.0.1:15443 svc.example HTTPS

./sounding sign -zone examples/example.zone -origin example. -nsec3   # sign and print
./sounding lab -list                                   # prepared cases
./sounding lab www.badsig.com A                        # trace and explanation
./sounding attack -races 2000 -guesses 300             # poisoning campaign
./sounding rollover                                    # rollover timelines
```

The web page: `./scripts/build-web.sh`, then serve `web/dist` with any static file server.

## Testing

```sh
gofmt -l . && go vet ./...
go test ./...                    # unit, conformance, oracle, scenario, attack tests
go test -race -short ./...
./scripts/fuzz.sh 20s            # FuzzUnpack, FuzzParse, FuzzResolver
./scripts/mutants.sh             # planted bugs must make tests fail
go test -run XXX -bench . ./auth ./lab
cd e2e && npm install && npx playwright test   # after ./scripts/build-web.sh
```

What the tests check:

- Presentation form, wire form and RFC 3597 generic form of every type agree; 2,000 random messages round-trip byte for byte; RFC 4034 name ordering; RFC 5155 appendix A NSEC3 hashes; the RFC 4034 key tag and DS example.
- A conformance table written from RFC 4592 section 2.2.1, RFC 1034, RFC 6672 and RFC 4035: 22 queries with the expected rcode, AA bit, answer and authority. The same table is signed three ways (NSEC, NSEC3, NSEC3 opt-out) and every response must validate with the expected status; then each NSEC, NSEC3 or RRSIG is removed in turn and the response must stop validating.
- An oracle test: 40 random zones, 30 queries each, compared against a brute-force existence check that scans owner names directly; then 7,200 forged denials built from real signed NSEC/NSEC3 records. In the last run 530 forged denials validated, and every one of them made a true claim. This test found a real bug: an NSEC whose next name lay below the query name was accepted as proof of NXDOMAIN for an empty non-terminal.
- Lab scenarios (16 cases), caching, negative caching expiry at the SOA minimum, aggressive NSEC, serve-stale, QNAME minimisation, RTT-based server choice and recovery from 50 % packet loss.
- Transports, truncation and TCP fallback, TSIG-signed UPDATE with prerequisites, IXFR and AXFR, NOTIFY and rate limiting over real loopback sockets.
- Playwright: layout at 375 and 1024 pixels with Verdana forced (no sideways overflow, no clipped controls, every view drawn), a secure resolution with packet decoding, a bogus chain with the failing link marked, cache ageing and serve-stale, and keyboard use.

## Measured results

Measured on a shared Intel Mac (GOMAXPROCS=3, other jobs running), so treat the timings as rough.

| Measurement | Result |
| --- | --- |
| Server: parse, answer and pack one UDP query, in process | 12.2 µs per query, about 82,000 per second per core; 96 allocations |
| Same for a DO query against an NSEC3-signed zone (NXDOMAIN proof) | 114 µs per query |
| Cold validating resolution of `www.example.com` in the lab (6 queries, 3 DNSKEY checks) | 0.94 ms |
| Zipf (s = 1.1) workload over 2,000 names through one warm resolver | 23.6 µs per lookup, cache hit rate 0.936 |
| Kaminsky campaign, 2,000 races, 300 forged answers per race, random IDs only | attacker won 9 races (0.45 %); 9.2 expected |
| Same with 0x20 only / random ports / random ports and 0x20 | 0 wins each; all 600,000 forged datagrams rejected |
| Planted bugs | 11 of 11 caught |
| Fuzzing (20 s each) | no failures; roughly 16,000, 30,000 and 1,200 executions per second for the codec, zone parser and resolver |
| WebAssembly module | 7.8 MB uncompressed |

The UDP and TCP servers were checked for correctness over loopback, but not benchmarked over sockets.

## Limitations

- Study code. No hardening against resource exhaustion beyond size limits, the RRL bucket cap and query budgets. No access control except TSIG for updates and transfers.
- The resolver is not safe for concurrent use and keeps learned zone cuts without expiry. It only follows IPv4 glue and addresses. It does not do DNS over TLS or HTTPS upstream; it talks to the lab network (the `resolver.Network` interface could carry real UDP, but no such transport is included).
- Aggressive negative caching uses NSEC only, not NSEC3.
- In opt-out spans the validator returns insecure for NXDOMAIN and wildcard answers; validators differ on some of these corner cases.
- TSIG computes the MAC over the re-encoded message rather than the exact received bytes, so it interoperates with itself but may not with other implementations when they compress names differently. Multi-message TSIG for transfers is not implemented; transfers check the request's TSIG only.
- Dynamic updates do not re-sign signed zones. IXFR is served from the update journal only.
- Server cookies are an 8-byte HMAC of client cookie and address, not the full RFC 9018 format.
- The rollover checker reasons about key sets and cache ages; it does not sign real zones at each step.
- The browser page needs WebAssembly and downloads a 7.8 MB module (GitHub Pages compresses it in transit).

## License

MIT. See [LICENSE](LICENSE).
