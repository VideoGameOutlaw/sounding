// Package serve puts an auth.Server on real sockets: UDP, TCP, DNS over
// TLS (RFC 7858) and DNS over HTTPS (RFC 8484), and provides the matching
// client used by the dig command.
package serve

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/VideoGameOutlaw/sounding/auth"
)

// Listeners holds running listeners so they can be closed together.
type Listeners struct {
	UDP   net.PacketConn
	TCP   net.Listener
	TLS   net.Listener
	HTTPS net.Listener
	http  *http.Server
	wg    sync.WaitGroup
}

// Addrs reports the bound addresses.
func (l *Listeners) Addrs() map[string]string {
	m := map[string]string{}
	if l.UDP != nil {
		m["udp"] = l.UDP.LocalAddr().String()
	}
	if l.TCP != nil {
		m["tcp"] = l.TCP.Addr().String()
	}
	if l.TLS != nil {
		m["tls"] = l.TLS.Addr().String()
	}
	if l.HTTPS != nil {
		m["https"] = l.HTTPS.Addr().String()
	}
	return m
}

// Close stops every listener and waits for the loops to end.
func (l *Listeners) Close() {
	if l.UDP != nil {
		l.UDP.Close()
	}
	if l.TCP != nil {
		l.TCP.Close()
	}
	if l.TLS != nil {
		l.TLS.Close()
	}
	if l.http != nil {
		l.http.Close()
	}
	l.wg.Wait()
}

// Config names the addresses to listen on; empty means "do not listen".
type Config struct {
	UDP, TCP, TLS, HTTPS string
	Cert                 *tls.Certificate
}

// Start opens the configured listeners for s.
func Start(s *auth.Server, c Config) (*Listeners, error) {
	l := &Listeners{}
	fail := func(err error) (*Listeners, error) {
		l.Close()
		return nil, err
	}
	if c.UDP != "" {
		pc, err := net.ListenPacket("udp", c.UDP)
		if err != nil {
			return fail(err)
		}
		l.UDP = pc
		l.wg.Add(1)
		go func() { defer l.wg.Done(); serveUDP(s, pc) }()
	}
	if c.TCP != "" {
		ln, err := net.Listen("tcp", c.TCP)
		if err != nil {
			return fail(err)
		}
		l.TCP = ln
		l.wg.Add(1)
		go func() { defer l.wg.Done(); serveStream(s, ln) }()
	}
	if (c.TLS != "" || c.HTTPS != "") && c.Cert == nil {
		return fail(errors.New("serve: TLS and HTTPS need a certificate"))
	}
	if c.TLS != "" {
		ln, err := tls.Listen("tcp", c.TLS, &tls.Config{Certificates: []tls.Certificate{*c.Cert}, NextProtos: []string{"dot"}, MinVersion: tls.VersionTLS12})
		if err != nil {
			return fail(err)
		}
		l.TLS = ln
		l.wg.Add(1)
		go func() { defer l.wg.Done(); serveStream(s, ln) }()
	}
	if c.HTTPS != "" {
		ln, err := tls.Listen("tcp", c.HTTPS, &tls.Config{Certificates: []tls.Certificate{*c.Cert}, NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS12})
		if err != nil {
			return fail(err)
		}
		l.HTTPS = ln
		mux := http.NewServeMux()
		mux.Handle("/dns-query", DoHHandler(s))
		l.http = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		l.wg.Add(1)
		go func() { defer l.wg.Done(); _ = l.http.Serve(ln) }()
	}
	return l, nil
}

func addrOf(a net.Addr) netip.Addr {
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return ap.Addr().Unmap()
	}
	return netip.Addr{}
}

func serveUDP(s *auth.Server, pc net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		go func() {
			for _, r := range s.Handle(pkt, addrOf(from), false) {
				_, _ = pc.WriteTo(r, from)
			}
		}()
	}
}

func serveStream(s *auth.Server, ln net.Listener) {
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer c.Close()
			for {
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				pkt, err := ReadFrame(c)
				if err != nil {
					return
				}
				for _, r := range s.Handle(pkt, addrOf(c.RemoteAddr()), true) {
					if WriteFrame(c, r) != nil {
						return
					}
				}
			}
		}()
	}
}

// ReadFrame reads one length-prefixed message (RFC 1035 section 4.2.2).
func ReadFrame(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(r, b)
	return b, err
}

// WriteFrame writes one length-prefixed message.
func WriteFrame(w io.Writer, b []byte) error {
	_, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
	return err
}

// DoHHandler serves RFC 8484 GET (?dns=base64url) and POST requests.
func DoHHandler(s *auth.Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var pkt []byte
		var err error
		switch r.Method {
		case http.MethodGet:
			pkt, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		case http.MethodPost:
			if r.Header.Get("Content-Type") != "application/dns-message" {
				http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
				return
			}
			pkt, err = io.ReadAll(io.LimitReader(r.Body, 65535))
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err != nil || len(pkt) < 12 {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		out := s.Handle(pkt, addrOf(stringAddr(r.RemoteAddr)), true)
		if len(out) == 0 {
			http.Error(w, "no response", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out[0])
	})
}

type stringAddr string

func (s stringAddr) Network() string { return "tcp" }
func (s stringAddr) String() string  { return string(s) }

// Exchange sends query over network ("udp", "tcp", "tls" or "https") to
// addr and returns every response message read (several for AXFR).
func Exchange(ctx context.Context, network, addr string, query []byte, roots *tls.Config) ([][]byte, error) {
	d := net.Dialer{}
	switch network {
	case "udp":
		c, err := d.DialContext(ctx, "udp", addr)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		if dl, ok := ctx.Deadline(); ok {
			_ = c.SetDeadline(dl)
		}
		if _, err := c.Write(query); err != nil {
			return nil, err
		}
		buf := make([]byte, 65535)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return nil, err
			}
			// Accept only a reply carrying our ID.
			if n >= 2 && buf[0] == query[0] && buf[1] == query[1] {
				return [][]byte{append([]byte(nil), buf[:n]...)}, nil
			}
		}
	case "tcp", "tls":
		var c net.Conn
		var err error
		if network == "tls" {
			td := tls.Dialer{NetDialer: &d, Config: roots}
			c, err = td.DialContext(ctx, "tcp", addr)
		} else {
			c, err = d.DialContext(ctx, "tcp", addr)
		}
		if err != nil {
			return nil, err
		}
		defer c.Close()
		if dl, ok := ctx.Deadline(); ok {
			_ = c.SetDeadline(dl)
		}
		if err := WriteFrame(c, query); err != nil {
			return nil, err
		}
		return readStream(c, query)
	case "https":
		tr := &http.Transport{TLSClientConfig: roots, ForceAttemptHTTP2: true}
		defer tr.CloseIdleConnections()
		u := "https://" + addr + "/dns-query?dns=" + base64.RawURLEncoding.EncodeToString(query)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/dns-message")
		resp, err := (&http.Client{Transport: tr}).Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, errors.New("serve: DoH status " + resp.Status)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
		return [][]byte{b}, err
	}
	return nil, errors.New("serve: unknown network " + network)
}

// readStream reads one message, or for a zone transfer every message up to
// the closing SOA.
func readStream(c net.Conn, query []byte) ([][]byte, error) {
	isXFR := false
	if len(query) > 12 {
		// The question type sits after the first name; scan for it.
		i := 12
		for i < len(query) && query[i] != 0 {
			i += int(query[i]) + 1
		}
		if i+2 < len(query) {
			t := binary.BigEndian.Uint16(query[i+1:])
			isXFR = t == 252 || t == 251
		}
	}
	var out [][]byte
	soas := 0
	for {
		b, err := ReadFrame(c)
		if err != nil {
			if len(out) > 0 && isXFR {
				return out, nil
			}
			return nil, err
		}
		out = append(out, b)
		if !isXFR {
			return out, nil
		}
		soas += countSOA(b)
		if soas >= 2 || len(out) == 1 && countAnswers(b) <= 1 {
			return out, nil
		}
	}
}
