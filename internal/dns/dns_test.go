package dns

import (
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func buildQuery(t *testing.T, name string, typ dnsmessage.Type, cls dnsmessage.Class, opcode dnsmessage.OpCode, ednsSize uint16) []byte {
	t.Helper()
	n := dnsmessage.MustNewName(name)
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, OpCode: opcode, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: n, Type: typ, Class: cls}); err != nil {
		t.Fatal(err)
	}
	if ednsSize > 0 {
		if err := b.StartAdditionals(); err != nil {
			t.Fatal(err)
		}
		var opt dnsmessage.ResourceHeader
		_ = opt.SetEDNS0(int(ednsSize), dnsmessage.RCodeSuccess, false)
		if err := b.OPTResource(opt, dnsmessage.OPTResource{}); err != nil {
			t.Fatal(err)
		}
	}
	q, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func unpackMsg(t *testing.T, raw []byte) dnsmessage.Message {
	t.Helper()
	if len(raw) == 0 {
		t.Fatal("expected non-empty DNS reply")
	}
	var m dnsmessage.Message
	if err := m.Unpack(raw); err != nil {
		t.Fatalf("unpack failed: %v", err)
	}
	return m
}

func queryWire(t *testing.T, network, addr, name string, typ dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	q := buildQuery(t, name, typ, dnsmessage.ClassINET, 0, 0)
	c, err := net.Dial(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if network == "tcp" {
		q = append([]byte{byte(len(q) >> 8), byte(len(q))}, q...)
	}
	if _, err := c.Write(q); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	k, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if network == "tcp" {
		buf = buf[2:]
		k -= 2
	}
	return unpackMsg(t, buf[:k])
}

func startFakeUpstream(t *testing.T, answerCount int) (addr string, hits *atomic.Int64) {
	t.Helper()
	up, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { up.Close() })
	var count atomic.Int64
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := up.ReadFrom(buf)
			if err != nil {
				return
			}
			count.Add(1)
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			qs, err := p.Question()
			if err != nil {
				continue
			}
			rh := dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true, RecursionDesired: h.RecursionDesired}
			b := dnsmessage.NewBuilder(nil, rh)
			_ = b.StartQuestions()
			_ = b.Question(qs)
			_ = b.StartAnswers()
			for i := 0; i < answerCount; i++ {
				_ = b.AResource(
					dnsmessage.ResourceHeader{Name: qs.Name, Class: dnsmessage.ClassINET, TTL: 60},
					dnsmessage.AResource{A: [4]byte{203, 0, 113, byte(i%250 + 1)}},
				)
			}
			if out, err := b.Finish(); err == nil {
				_, _ = up.WriteTo(out, from)
			}
		}
	}()
	return up.LocalAddr().String(), &count
}

func TestServeMappedAndRecursionOff(t *testing.T) {
	upAddr, upHits := startFakeUpstream(t, 1)
	s := &Server{
		Hosts:     ParseHosts(strings.NewReader(DefaultHosts)),
		Upstream:  upAddr,
		TTL:       30,
		Recursion: RecursionOff,
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go s.serve(pc, ln)

	// Secondary Xbox 360 names.
	for _, nw := range []string{"udp", "tcp"} {
		for _, host := range []string{"XEMACS.xboxlive.com.", "xeas.xboxlive.com.", "xetgs.xboxlive.com.", "xexds.xboxlive.com."} {
			m := queryWire(t, nw, pc.LocalAddr().String(), host, dnsmessage.TypeA)
			if len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{145, 241, 228, 207} {
				t.Fatalf("%s %s: got %+v", nw, host, m)
			}
		}
	}
	// Primary Xbox 360 names (including notice.xbox.com & nexus.passport.com).
	for _, host := range []string{"notice.xbox.com.", "nexus.passport.com.", "login.live.com.", "xncsi.xboxlive.com."} {
		m := queryWire(t, "udp", pc.LocalAddr().String(), host, dnsmessage.TypeA)
		if len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{145, 241, 199, 19} {
			t.Fatalf("%s: got %+v", host, m)
		}
	}
	// AAAA and TXT on mapped names return empty NOERROR and NEVER touch upstream.
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeAAAA, dnsmessage.TypeTXT} {
		m := queryWire(t, "udp", pc.LocalAddr().String(), "xemacs.xboxlive.com.", typ)
		if m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 0 {
			t.Fatalf("type %v on mapped name: %+v", typ, m)
		}
	}
	// RecursionOff refuses unmapped domains over both UDP and TCP — even from loopback!
	for _, nw := range []string{"udp", "tcp"} {
		m := queryWire(t, nw, pc.LocalAddr().String(), "other.example.", dnsmessage.TypeA)
		if m.RCode != dnsmessage.RCodeRefused || len(m.Answers) != 0 {
			t.Fatalf("%s unmapped in RecursionOff: want REFUSED, got %+v", nw, m)
		}
	}
	if upHits.Load() != 0 {
		t.Fatalf("expected 0 upstream hits in RecursionOff, got %d", upHits.Load())
	}
}

func TestClosedResolverKnownConsoleGate(t *testing.T) {
	upAddr, upHits := startFakeUpstream(t, 1)
	// Zero-value Recursion must default to RecursionKnown (never open).
	s := &Server{
		Hosts:    ParseHosts(strings.NewReader(DefaultHosts)),
		Upstream: upAddr,
		TTL:      30,
	}

	unknown := netip.MustParseAddr("198.51.100.7")
	other := netip.MustParseAddr("198.51.100.8")
	qUnserved := buildQuery(t, "example.com.", dnsmessage.TypeA, dnsmessage.ClassINET, 0, 0)

	// 1. Unknown source querying unserved domain gets REFUSED, no bigger than query, 0 upstream calls.
	raw := s.ReplyFrom(qUnserved, "udp", unknown)
	m := unpackMsg(t, raw)
	if m.RCode != dnsmessage.RCodeRefused || len(m.Answers) != 0 {
		t.Fatalf("unknown source: want REFUSED, got %+v", m)
	}
	if len(raw) > len(qUnserved) {
		t.Fatalf("REFUSED reply (%d B) amplified query (%d B)", len(raw), len(qUnserved))
	}
	if upHits.Load() != 0 {
		t.Fatalf("unknown source hit upstream (%d times)", upHits.Load())
	}
	if s.Stats.RefusedUnknown.Load() != 1 {
		t.Fatalf("expected RefusedUnknown=1, got %d", s.Stats.RefusedUnknown.Load())
	}

	// 2. Reply() with no client IP is also fail-closed (never recurses).
	rawNoIP := s.Reply(qUnserved, "udp")
	if unpackMsg(t, rawNoIP).RCode != dnsmessage.RCodeRefused {
		t.Fatalf("Reply without client IP must refuse unserved domain")
	}
	if upHits.Load() != 0 {
		t.Fatalf("Reply without client IP hit upstream")
	}

	// 3. Querying a served Xbox 360 name succeeds and registers the source as a known console.
	qServed := buildQuery(t, "XEMACS.XBOXLIVE.COM.", dnsmessage.TypeA, dnsmessage.ClassINET, 0, 0)
	ans := unpackMsg(t, s.ReplyFrom(qServed, "udp", unknown))
	if ans.RCode != dnsmessage.RCodeSuccess || len(ans.Answers) != 1 ||
		ans.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{145, 241, 228, 207} {
		t.Fatalf("served name failed: %+v", ans)
	}

	// 4. Now that console may recurse for ordinary internet names.
	rec := unpackMsg(t, s.ReplyFrom(qUnserved, "udp", unknown))
	if rec.RCode != dnsmessage.RCodeSuccess || len(rec.Answers) != 1 {
		t.Fatalf("known console recursion failed: %+v", rec)
	}
	if upHits.Load() != 1 {
		t.Fatalf("expected 1 upstream hit for known console, got %d", upHits.Load())
	}

	// 5. Another unknown source is still REFUSED (both UDP and TCP).
	for _, nw := range []string{"udp", "tcp"} {
		ref := unpackMsg(t, s.ReplyFrom(qUnserved, nw, other))
		if ref.RCode != dnsmessage.RCodeRefused {
			t.Fatalf("%s other unknown source: want REFUSED, got %+v", nw, ref)
		}
	}
	if upHits.Load() != 1 {
		t.Fatalf("other unknown source hit upstream: got %d hits", upHits.Load())
	}

	// 6. Loopback is allowed in known mode (matches nn-sssl-dns).
	lo := unpackMsg(t, s.ReplyFrom(qUnserved, "udp", netip.MustParseAddr("127.0.0.1")))
	if lo.RCode != dnsmessage.RCodeSuccess || len(lo.Answers) != 1 {
		t.Fatalf("loopback in known mode: got %+v", lo)
	}
}

func TestEmptyUpstreamRefusesUnserved(t *testing.T) {
	s := &Server{
		Hosts:     ParseHosts(strings.NewReader(DefaultHosts)),
		Upstream:  "",
		Recursion: RecursionOpen,
	}
	q := buildQuery(t, "example.com.", dnsmessage.TypeA, dnsmessage.ClassINET, 0, 0)
	m := unpackMsg(t, s.ReplyFrom(q, "udp", netip.MustParseAddr("198.51.100.7")))
	if m.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("empty upstream: want REFUSED, got %+v", m)
	}
}

func TestRefusedTypesClassesAndOpcodes(t *testing.T) {
	upAddr, upHits := startFakeUpstream(t, 1)
	s := &Server{
		Hosts:     ParseHosts(strings.NewReader(DefaultHosts)),
		Upstream:  upAddr,
		Recursion: RecursionOpen,
	}
	client := netip.MustParseAddr("198.51.100.7")

	// ANY is refused for BOTH mapped and unmapped names.
	for _, name := range []string{"xemacs.xboxlive.com.", "example.com."} {
		q := buildQuery(t, name, dnsmessage.TypeALL, dnsmessage.ClassINET, 0, 0)
		raw := s.ReplyFrom(q, "udp", client)
		m := unpackMsg(t, raw)
		if m.RCode != dnsmessage.RCodeRefused || len(m.Answers) != 0 {
			t.Fatalf("ANY %s: want REFUSED, got %+v", name, m)
		}
		if len(raw) > len(q) {
			t.Fatalf("ANY %s amplified: %d > %d", name, len(raw), len(q))
		}
	}

	// Amplification-prone types refused on recursion.
	for _, typ := range []dnsmessage.Type{10, dnsmessage.TypeTXT, 43, 46, 47, 48, 50, 51, 59, 60, 99, 251, 252, 253, 254} {
		q := buildQuery(t, "example.com.", typ, dnsmessage.ClassINET, 0, 0)
		m := unpackMsg(t, s.ReplyFrom(q, "udp", client))
		if m.RCode != dnsmessage.RCodeRefused {
			t.Fatalf("type %d: want REFUSED, got %+v", typ, m)
		}
	}

	// Non-IN class (CHAOS) refused, non-QUERY opcode -> NOTIMP.
	qChaos := buildQuery(t, "version.bind.", dnsmessage.TypeTXT, dnsmessage.ClassCHAOS, 0, 0)
	if unpackMsg(t, s.ReplyFrom(qChaos, "udp", client)).RCode != dnsmessage.RCodeRefused {
		t.Fatal("CHAOS query must be REFUSED")
	}
	qMappedChaos := buildQuery(t, "xemacs.xboxlive.com.", dnsmessage.TypeA, dnsmessage.ClassCHAOS, 0, 0)
	if unpackMsg(t, s.ReplyFrom(qMappedChaos, "udp", client)).RCode != dnsmessage.RCodeRefused {
		t.Fatal("mapped CHAOS query must be REFUSED")
	}
	qOpcode := buildQuery(t, "example.com.", dnsmessage.TypeA, dnsmessage.ClassINET, 2, 0)
	if unpackMsg(t, s.ReplyFrom(qOpcode, "udp", client)).RCode != dnsmessage.RCodeNotImplemented {
		t.Fatal("non-QUERY opcode must return NOTIMP")
	}

	if upHits.Load() != 0 {
		t.Fatalf("refused queries must never hit upstream; got %d hits", upHits.Load())
	}
}

func TestUDPTruncationClamp(t *testing.T) {
	// 50 A records > 512 bytes (and > 800 bytes).
	upAddr, _ := startFakeUpstream(t, 50)
	s := &Server{
		Hosts:           ParseHosts(strings.NewReader(DefaultHosts)),
		Upstream:        upAddr,
		Recursion:       RecursionOpen,
		RecursiveMaxUDP: 1232,
	}
	client := netip.MustParseAddr("198.51.100.7")

	// Without EDNS: 512-byte cap triggers TC=1 empty reply.
	qNoEDNS := buildQuery(t, "big.example.", dnsmessage.TypeA, dnsmessage.ClassINET, 0, 0)
	m := unpackMsg(t, s.ReplyFrom(qNoEDNS, "udp", client))
	if !m.Truncated || len(m.Answers) != 0 {
		t.Fatalf("expected TC=1 empty reply without EDNS, got %+v", m)
	}

	// Even with EDNS 4096, RecursiveMaxUDP=512 clamps and truncates.
	s.RecursiveMaxUDP = 512
	qEDNS := buildQuery(t, "big.example.", dnsmessage.TypeA, dnsmessage.ClassINET, 0, 4096)
	m2 := unpackMsg(t, s.ReplyFrom(qEDNS, "udp", client))
	if !m2.Truncated || len(m2.Answers) != 0 {
		t.Fatalf("expected TC=1 empty reply when clamped to 512, got %+v", m2)
	}
}

func TestRateLimiterAndKnownSourcesBounds(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	clock := func() time.Time { return now }

	lim := NewRateLimiter(20, 2, 2, 2, clock)
	s := &Server{
		Hosts:   ParseHosts(strings.NewReader(DefaultHosts)),
		Limiter: lim,
	}
	q := buildQuery(t, "xemacs.xboxlive.com.", dnsmessage.TypeA, dnsmessage.ClassINET, 0, 0)

	// 2 queries in same /24 pass, next 2 drop then slip (TC=1).
	if s.ReplyFrom(q, "udp", netip.MustParseAddr("198.51.100.1")) == nil {
		t.Fatal("1st query should pass")
	}
	if s.ReplyFrom(q, "udp", netip.MustParseAddr("198.51.100.2")) == nil {
		t.Fatal("2nd query should pass")
	}
	if s.ReplyFrom(q, "udp", netip.MustParseAddr("198.51.100.3")) != nil {
		t.Fatal("3rd query should drop")
	}
	slipped := s.ReplyFrom(q, "udp", netip.MustParseAddr("198.51.100.4"))
	if sm := unpackMsg(t, slipped); !sm.Truncated || len(sm.Answers) != 0 {
		t.Fatalf("4th query should slip TC=1, got %+v", sm)
	}
	// TCP is never rate-limited.
	if m := unpackMsg(t, s.ReplyFrom(q, "tcp", netip.MustParseAddr("198.51.100.4"))); len(m.Answers) != 1 {
		t.Fatalf("TCP must not be rate-limited: %+v", m)
	}
	// Separate /24 passes; third /24 hits overflow bucket keeping map bounded at 2.
	if s.ReplyFrom(q, "udp", netip.MustParseAddr("198.51.101.1")) == nil {
		t.Fatal("separate /24 should pass")
	}
	_ = s.ReplyFrom(q, "udp", netip.MustParseAddr("198.51.102.1"))
	if lim.Len() != 2 {
		t.Fatalf("expected limiter bounded at 2, got %d", lim.Len())
	}
	now = now.Add(2 * time.Minute)
	lim.Sweep(time.Minute)
	if lim.Len() != 0 {
		t.Fatalf("expected swept limiter len=0, got %d", lim.Len())
	}

	// KnownSources: expiry, bounded capacity, IPv6 /64 grouping, loopback.
	ks := NewKnownSources(10*time.Second, 2, clock)
	a1 := netip.MustParseAddr("198.51.100.1")
	a2 := netip.MustParseAddr("198.51.100.2")
	v6a := netip.MustParseAddr("2001:db8:1:2::1")
	v6b := netip.MustParseAddr("2001:db8:1:2::99")
	ks.Add(a1)
	if !ks.Has(a1) || ks.Has(a2) {
		t.Fatal("known source lookup mismatch")
	}
	now = now.Add(11 * time.Second)
	if ks.Has(a1) {
		t.Fatal("expired known source must not match")
	}
	ks.Add(a1)
	ks.Add(a2)
	ks.Add(v6a)
	if ks.Len() != 2 || ks.Has(a1) || !ks.Has(v6b) {
		t.Fatalf("eviction / IPv6 /64 grouping failed: len=%d", ks.Len())
	}
	if !ks.Has(netip.MustParseAddr("::1")) {
		t.Fatal("loopback must be known")
	}
}

func TestParseRecursionDefaultsClosed(t *testing.T) {
	for _, raw := range []string{"", "known", "KNOWN", "garbage"} {
		if got := ParseRecursion(raw); got != RecursionKnown {
			t.Fatalf("ParseRecursion(%q) = %q, want known", raw, got)
		}
	}
	if ParseRecursion("off") != RecursionOff {
		t.Fatal("ParseRecursion(off) failed")
	}
	if ParseRecursion("open") != RecursionOpen {
		t.Fatal("ParseRecursion(open) failed")
	}
}

// The file shipped for deploy must equal the compiled-in default.
func TestDeployFileMatchesDefault(t *testing.T) {
	b, err := os.ReadFile("../../deploy/x360-dns.hosts")
	if err != nil || string(b) != DefaultHosts {
		t.Fatal("deploy/x360-dns.hosts differs from internal/dns/hosts.txt")
	}
}
