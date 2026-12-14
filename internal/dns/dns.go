// Package dns is a closed console DNS server: it answers served Xbox Live
// hostnames authoritatively for everyone and recurses other names only for
// known consoles (or refuses them when recursion is off).
package dns

import (
	"bufio"
	"context"
	_ "embed"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

//go:embed hosts.txt
var DefaultHosts string

// ParseHosts reads hosts-style lines into a lower-case name -> address map.
func ParseHosts(r io.Reader) map[string][4]byte {
	m := map[string][4]byte{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		ip, err := netip.ParseAddr(f[0])
		if err != nil || !ip.Is4() {
			continue
		}
		for _, n := range f[1:] {
			m[strings.ToLower(strings.TrimSuffix(n, "."))+"."] = ip.As4()
		}
	}
	return m
}

// LoadHosts reads path, or the compiled-in default when path is empty.
func LoadHosts(path string) (map[string][4]byte, error) {
	if path == "" {
		return ParseHosts(strings.NewReader(DefaultHosts)), nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseHosts(f), nil
}

type Server struct {
	Hosts           map[string][4]byte
	Upstream        string        // host:port; empty disables recursion
	TTL             uint32        // seconds; defaults to 30
	Recursion       RecursionMode // defaults to RecursionKnown (never open)
	Known           *KnownSources // initialized lazily if nil
	Limiter         *RateLimiter  // optional per-prefix UDP rate limiter
	RecursiveMaxUDP int           // largest UDP recursive reply (default 1232)
	Stats           GuardStats

	mu   sync.Mutex
	seen map[string]time.Time
}

func (s *Server) recursionMode() RecursionMode {
	if s.Recursion == "" {
		return RecursionKnown
	}
	return s.Recursion
}

func (s *Server) known() *KnownSources {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Known == nil {
		s.Known = NewKnownSources(DefaultKnownTTL, DefaultKnownMax, nil)
	}
	return s.Known
}

func (s *Server) ttl() uint32 {
	if s.TTL == 0 {
		return 30
	}
	return s.TTL
}

func (s *Server) recursiveMaxUDP() int {
	n := s.RecursiveMaxUDP
	if n <= 0 {
		return DefaultRecursiveMaxUDP
	}
	if n < MinUDPSize {
		return MinUDPSize
	}
	if n > MaxUDPSize {
		return MaxUDPSize
	}
	return n
}

func (s *Server) logOnce(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil {
		s.seen = map[string]time.Time{}
	}
	if time.Since(s.seen[name]) > time.Minute {
		s.seen[name] = time.Now()
		log.Printf("answered %s", name)
	}
}

// clientUDPLimit reads the client's EDNS UDP payload size (if any), clamped to [512, maxUDP].
func clientUDPLimit(p *dnsmessage.Parser, maxUDP int) int {
	_ = p.SkipAllQuestions()
	_ = p.SkipAllAnswers()
	_ = p.SkipAllAuthorities()
	for {
		ah, err := p.AdditionalHeader()
		if err != nil {
			break
		}
		if ah.Type == dnsmessage.TypeOPT {
			asked := int(ah.Class)
			if asked < MinUDPSize {
				asked = MinUDPSize
			}
			if asked > maxUDP {
				asked = maxUDP
			}
			return asked
		}
		if err := p.SkipAdditional(); err != nil {
			break
		}
	}
	return MinUDPSize
}

// Reply answers one query packet without a client address (fail-closed in
// RecursionKnown mode: unmapped names are refused).
func (s *Server) Reply(q []byte, network string) []byte {
	return s.ReplyFrom(q, network, netip.Addr{})
}

// ReplyFrom answers one query packet from client. network is "udp" or "tcp"
// and picks the upstream transport and whether UDP guards apply.
func (s *Server) ReplyFrom(q []byte, network string, client netip.Addr) []byte {
	s.Stats.Queries.Add(1)

	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil || h.Response {
		s.Stats.Malformed.Add(1)
		return nil
	}
	qs, err := p.Question()
	if err != nil {
		s.Stats.Malformed.Add(1)
		return nil
	}
	maxUDP := s.recursiveMaxUDP()
	udpCap := clientUDPLimit(&p, maxUDP)

	if network == "udp" && s.Limiter != nil && client.IsValid() {
		switch s.Limiter.Check(client) {
		case VerdictDrop:
			s.Stats.RateLimitedDropped.Add(1)
			return nil
		case VerdictSlip:
			s.Stats.RateLimitedSlipped.Add(1)
			return minimalReply(h, &qs, dnsmessage.RCodeSuccess, true)
		}
	}

	// ANY is refused for every name, mapped or not.
	if qs.Type == dnsmessage.TypeALL {
		s.Stats.RefusedType.Add(1)
		return minimalReply(h, &qs, dnsmessage.RCodeRefused, false)
	}
	if h.OpCode != 0 {
		s.Stats.RefusedOther.Add(1)
		return minimalReply(h, &qs, dnsmessage.RCodeNotImplemented, false)
	}
	if qs.Class != dnsmessage.ClassINET {
		s.Stats.RefusedOther.Add(1)
		return minimalReply(h, &qs, dnsmessage.RCodeRefused, false)
	}

	name := strings.ToLower(qs.Name.String())
	if ip, ok := s.Hosts[name]; ok {
		s.Stats.AnsweredOurs.Add(1)
		if client.IsValid() {
			s.known().Add(client)
		}
		rh := dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RecursionDesired: h.RecursionDesired}
		b := dnsmessage.NewBuilder(nil, rh)
		b.EnableCompression()
		_ = b.StartQuestions()
		_ = b.Question(qs)
		_ = b.StartAnswers()
		if qs.Type == dnsmessage.TypeA {
			_ = b.AResource(dnsmessage.ResourceHeader{Name: qs.Name, Class: dnsmessage.ClassINET, TTL: s.ttl()}, dnsmessage.AResource{A: ip})
			s.logOnce(name)
		}
		out, err := b.Finish()
		if err != nil {
			return nil
		}
		return out
	}

	// Unmapped name: refuse amplification-prone types even for known consoles.
	if isRefusedRecursiveType(qs.Type) {
		s.Stats.RefusedType.Add(1)
		return minimalReply(h, &qs, dnsmessage.RCodeRefused, false)
	}

	// Closed resolver (#81): only known consoles may recurse (never open by default).
	mode := s.recursionMode()
	if mode == RecursionOff || s.Upstream == "" || (mode == RecursionKnown && !s.known().Has(client)) {
		s.Stats.RefusedUnknown.Add(1)
		return minimalReply(h, &qs, dnsmessage.RCodeRefused, false)
	}

	s.Stats.Recursed.Add(1)
	reply := s.forward(q, network)
	if network == "udp" && len(reply) > udpCap {
		s.Stats.Truncated.Add(1)
		return minimalReply(h, &qs, dnsmessage.RCodeSuccess, true)
	}
	return reply
}

func (s *Server) forward(q []byte, network string) []byte {
	c, err := net.DialTimeout(network, s.Upstream, 3*time.Second)
	if err != nil {
		s.Stats.UpstreamFailed.Add(1)
		return servfail(q)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	buf := make([]byte, 0, 2+len(q))
	if network == "tcp" {
		buf = append(buf, byte(len(q)>>8), byte(len(q)))
	}
	if _, err := c.Write(append(buf, q...)); err != nil {
		s.Stats.UpstreamFailed.Add(1)
		return servfail(q)
	}
	if network == "tcp" {
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			s.Stats.UpstreamFailed.Add(1)
			return servfail(q)
		}
		r := make([]byte, int(l[0])<<8|int(l[1]))
		if _, err := io.ReadFull(c, r); err != nil {
			s.Stats.UpstreamFailed.Add(1)
			return servfail(q)
		}
		return r
	}
	r := make([]byte, 4096)
	n, err := c.Read(r)
	if err != nil {
		s.Stats.UpstreamFailed.Add(1)
		return servfail(q)
	}
	return r[:n]
}

func servfail(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	r := append([]byte(nil), q[:12]...)
	r[2] = r[2]&0x01 | 0x80
	r[3] = 2
	r[6], r[7], r[8], r[9], r[10], r[11] = 0, 0, 0, 0, 0, 0
	return r
}

func addrFromNetAddr(a net.Addr) netip.Addr {
	switch v := a.(type) {
	case *net.UDPAddr:
		if ip, ok := netip.AddrFromSlice(v.IP); ok {
			return ip.Unmap()
		}
	case *net.TCPAddr:
		if ip, ok := netip.AddrFromSlice(v.IP); ok {
			return ip.Unmap()
		}
	}
	return netip.Addr{}
}

// Serve runs UDP and TCP on addr until either fails.
func (s *Server) Serve(addr string) error { return s.ServeContext(context.Background(), addr) }

// ServeContext closes both transports on shutdown or a listener failure.
func (s *Server) ServeContext(ctx context.Context, addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		pc.Close()
		return err
	}
	defer ln.Close()
	defer pc.Close()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close(); _ = pc.Close() })
	defer stop()
	err = s.serve(pc, ln)
	if ctx.Err() != nil && errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func (s *Server) serve(pc net.PacketConn, ln net.Listener) error {
	done := make(chan struct{})
	defer close(done)
	go func() {
		limTick := time.NewTicker(time.Minute)
		knownTick := time.NewTicker(10 * time.Minute)
		defer limTick.Stop()
		defer knownTick.Stop()
		for {
			select {
			case <-done:
				return
			case <-limTick.C:
				if s.Limiter != nil {
					s.Limiter.Sweep(time.Minute)
				}
			case <-knownTick.C:
				s.known().Sweep()
			}
		}
	}()

	errc := make(chan error, 2)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				errc <- err
				return
			}
			q := append([]byte(nil), buf[:n]...)
			client := addrFromNetAddr(from)
			go func() {
				if r := s.ReplyFrom(q, "udp", client); r != nil {
					_, _ = pc.WriteTo(r, from)
				}
			}()
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				errc <- err
				return
			}
			go s.tcpConn(c)
		}
	}()
	return <-errc
}

func (s *Server) tcpConn(c net.Conn) {
	defer c.Close()
	client := addrFromNetAddr(c.RemoteAddr())
	for {
		c.SetDeadline(time.Now().Add(10 * time.Second))
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		q := make([]byte, int(l[0])<<8|int(l[1]))
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		r := s.ReplyFrom(q, "tcp", client)
		if r == nil {
			return
		}
		if _, err := c.Write(append([]byte{byte(len(r) >> 8), byte(len(r))}, r...)); err != nil {
			return
		}
	}
}
