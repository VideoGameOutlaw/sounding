// Package tsig signs and verifies DNS messages with HMAC-SHA256
// transaction signatures (RFC 8945).
package tsig

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"

	"github.com/VideoGameOutlaw/sounding/dns"
)

// Algorithm is the only algorithm offered: hmac-sha256.
const Algorithm dns.Name = "hmac-sha256."

// Fudge is the allowed clock skew in seconds.
const Fudge = 300

// Errors from Verify.
var (
	ErrNoTSIG  = errors.New("tsig: message is not signed")
	ErrBadKey  = errors.New("tsig: unknown key")
	ErrBadSig  = errors.New("tsig: MAC does not match")
	ErrBadTime = errors.New("tsig: time outside the fudge window")
)

func lowerWire(n dns.Name) []byte {
	var b []byte
	for _, l := range n.Labels() {
		l = strings.ToLower(l)
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

func mac(secret, requestMAC, unsigned []byte, keyName dns.Name, t *dns.TSIG) []byte {
	h := hmac.New(sha256.New, secret)
	if requestMAC != nil {
		h.Write(binary.BigEndian.AppendUint16(nil, uint16(len(requestMAC))))
		h.Write(requestMAC)
	}
	h.Write(unsigned)
	v := lowerWire(keyName)
	v = binary.BigEndian.AppendUint16(v, uint16(dns.ClassANY))
	v = binary.BigEndian.AppendUint32(v, 0)
	v = append(v, lowerWire(t.Algorithm)...)
	x := t.TimeSigned
	v = append(v, byte(x>>40), byte(x>>32), byte(x>>24), byte(x>>16), byte(x>>8), byte(x))
	v = binary.BigEndian.AppendUint16(v, t.Fudge)
	v = binary.BigEndian.AppendUint16(v, t.Error)
	v = binary.BigEndian.AppendUint16(v, uint16(len(t.OtherData)))
	v = append(v, t.OtherData...)
	h.Write(v)
	return h.Sum(nil)
}

// Sign appends a TSIG record to m and returns the packed message and its
// MAC. For a response, requestMAC is the MAC of the request.
func Sign(m *dns.Msg, keyName dns.Name, secret []byte, now uint64, requestMAC []byte) ([]byte, []byte, error) {
	unsigned, err := m.Pack()
	if err != nil {
		return nil, nil, err
	}
	t := &dns.TSIG{Algorithm: Algorithm, TimeSigned: now, Fudge: Fudge, OrigID: m.ID}
	t.MAC = mac(secret, requestMAC, unsigned, keyName, t)
	s := *m
	s.Extra = append(append([]dns.RR{}, m.Extra...), dns.RR{Name: keyName, Type: dns.TypeTSIG, Class: dns.ClassANY, Data: t})
	b, err := s.Pack()
	return b, t.MAC, err
}

// Verify checks the TSIG on wire message b against the keys and returns
// the key name and MAC. The record must be the last one (RFC 8945 5.1).
func Verify(b []byte, keys map[dns.Name][]byte, now uint64, requestMAC []byte) (dns.Name, []byte, error) {
	var m dns.Msg
	if err := m.Unpack(b); err != nil {
		return "", nil, err
	}
	if len(m.Extra) == 0 || m.Extra[len(m.Extra)-1].Type != dns.TypeTSIG {
		return "", nil, ErrNoTSIG
	}
	rr := m.Extra[len(m.Extra)-1]
	t := rr.Data.(*dns.TSIG)
	var secret []byte
	for k, s := range keys {
		if k.Equal(rr.Name) {
			secret = s
		}
	}
	if secret == nil || !t.Algorithm.Equal(Algorithm) {
		return rr.Name, nil, ErrBadKey
	}
	m.Extra = m.Extra[:len(m.Extra)-1]
	m.ID = t.OrigID
	unsigned, err := m.Pack()
	if err != nil {
		return rr.Name, nil, err
	}
	if !hmac.Equal(mac(secret, requestMAC, unsigned, rr.Name, t), t.MAC) {
		return rr.Name, nil, ErrBadSig
	}
	if now > t.TimeSigned+uint64(t.Fudge) || t.TimeSigned > now+uint64(t.Fudge) {
		return rr.Name, t.MAC, ErrBadTime
	}
	return rr.Name, t.MAC, nil
}
