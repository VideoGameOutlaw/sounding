# Design notes

## Packages

| Package | Role |
| --- | --- |
| `dns` | Names, record types, messages, EDNS(0) options, presentation format |
| `zone` | Zone storage (canonical order, empty non-terminals, cuts) and the master file parser |
| `dnssec` | Keys, signing, NSEC/NSEC3 chains, denial proofs, response validation, rollover checker |
| `tsig` | HMAC-SHA256 transaction signatures |
| `auth` | Transport-independent authoritative server: answers, transfers, UPDATE, NOTIFY, RRL |
| `serve` | UDP, TCP, DoT and DoH listeners and the matching client |
| `resolver` | Iterative validating resolver, cache, trace explainer |
| `lab` | Simulated network and world, misconfigured zones, poisoning campaign |
| `cmd/sounding` | Command line tool |
| `cmd/wasm` | The lab for the browser page (`web/`) |

`auth`, `dnssec`, `resolver` and `lab` do not import `net`, which keeps the WebAssembly build free of the network stack.

## Where the expected outcomes come from

- `auth/conformance_test.go`: RFC 4592 section 2.2.1 (the example zone and its eight queries), RFC 1034 section 4.3.2 (empty non-terminals, glue, CNAME), RFC 6672 sections 2.2 and 3 (DNAME substitution, owner not redirected, YXDOMAIN on overflow), RFC 4035 section 3.1.4 (DS at a cut), RFC 2308 section 3 (negative TTL).
- The signed variant: RFC 4035 section 3.1.3 (which NSEC records prove what), RFC 5155 section 7.2 (closest encloser, next closer, wildcard), RFC 5155 section 9.2 (opt-out gives no proof of non-existence).
- `dnssec/dnssec_test.go`: RFC 5155 appendix A hashes, RFC 4034 section 5.4 DS example and key tag.
- `dnssec/rollover.go`: RFC 6781 sections 4.1.1.1 and 4.1.2.

## Validation states

- **secure**: every RRset verified from the root trust anchor down.
- **insecure**: a signed parent proved there is no DS (NSEC/NSEC3 bitmap without DS, or an opt-out span), or the proof rests on an opt-out NSEC3.
- **bogus**: a signature failed, expired, or a required proof is missing; the resolver answers SERVFAIL with an extended error (6 bogus, 7 signature expired).
- **indeterminate**: no trust anchor, validation switched off, or no server answered.

## The poisoning model

The attacker is off-path. It triggers a lookup of `rndN.bank.com` and sends `guesses` forged answers that arrive before the real reply. It knows the name it typed (in lower case) but not the query ID, source port or the letter case the resolver chose. The resolver accepts the first datagram that matches all of these. With random IDs alone the chance per race is `guesses / 65536`; random ports multiply the space by 64,512 and 0x20 by 2 to the power of the number of letters (10 in `rndN.bank.com`).
