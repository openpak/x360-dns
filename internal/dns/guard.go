package dns

import (
	"container/list"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// RecursionMode controls who may recurse for names outside Hosts.
type RecursionMode string

const (
	// RecursionKnown recurses only for sources that already queried a served
	// OpenPak name within KnownTTL (plus loopback). Everyone else gets REFUSED.
	RecursionKnown RecursionMode = "known"
	// RecursionOff refuses every query for a name outside Hosts.
	RecursionOff RecursionMode = "off"
	// RecursionOpen recurses for any source (explicit opt-in only; never default).
	RecursionOpen RecursionMode = "open"
)

const (
	DefaultKnownTTL        = 48 * time.Hour
	DefaultKnownMax        = 100_000
	DefaultRate            = 20.0
	DefaultBurst           = 200.0
	DefaultSlip            = 2
	DefaultMaxBuckets      = 100_000
	DefaultIPv4Prefix      = 24
	DefaultIPv6Prefix      = 56
	DefaultRecursiveMaxUDP = 1232
	MinUDPSize             = 512
	MaxUDPSize             = 4096
)

// ParseRecursion parses X360_DNS_RECURSION, defaulting to RecursionKnown.
func ParseRecursion(raw string) RecursionMode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(RecursionOff):
		return RecursionOff
	case string(RecursionOpen):
		return RecursionOpen
	default:
		return RecursionKnown
	}
}

// GuardStats holds aggregate traffic counters only; no client IP is ever logged.
type GuardStats struct {
	Queries            atomic.Uint64
	AnsweredOurs       atomic.Uint64
	Recursed           atomic.Uint64
	RateLimitedDropped atomic.Uint64
	RateLimitedSlipped atomic.Uint64
	RefusedType        atomic.Uint64
	RefusedOther       atomic.Uint64
	RefusedUnknown     atomic.Uint64
	Malformed          atomic.Uint64
	Truncated          atomic.Uint64
	UpstreamFailed     atomic.Uint64
}

// isRefusedRecursiveType matches nn-sssl-dns's refused amplification-prone types.
func isRefusedRecursiveType(t dnsmessage.Type) bool {
	switch t {
	case 10, // NULL
		dnsmessage.TypeTXT, // 16
		43,                 // DS
		46,                 // RRSIG
		47,                 // NSEC
		48,                 // DNSKEY
		50,                 // NSEC3
		51,                 // NSEC3PARAM
		59,                 // CDS
		60,                 // CDNSKEY
		99,                 // SPF
		251,                // IXFR
		252,                // AXFR
		253,                // MAILB
		254,                // MAILA
		dnsmessage.TypeALL: // 255 ANY
		return true
	default:
		return false
	}
}

func prefixKey(addr netip.Addr, v4Bits, v6Bits int) netip.Prefix {
	addr = addr.Unmap()
	if addr.Is4() {
		if v4Bits < 0 {
			v4Bits = 0
		} else if v4Bits > 32 {
			v4Bits = 32
		}
		p, _ := addr.Prefix(v4Bits)
		return p
	}
	if v6Bits < 0 {
		v6Bits = 0
	} else if v6Bits > 128 {
		v6Bits = 128
	}
	p, _ := addr.Prefix(v6Bits)
	return p
}

// KnownSources tracks sources (IPv4 /32, IPv6 /64) that have asked for a served
// OpenPak name. Memory-only, bounded, never logged.
type KnownSources struct {
	mu    sync.Mutex
	ttl   time.Duration
	max   int
	now   func() time.Time
	order *list.List
	byKey map[netip.Prefix]*list.Element
}

type knownEntry struct {
	key     netip.Prefix
	expires time.Time
}

// NewKnownSources creates a bounded known-console table.
func NewKnownSources(ttl time.Duration, max int, now func() time.Time) *KnownSources {
	if ttl <= 0 {
		ttl = DefaultKnownTTL
	}
	if max <= 0 {
		max = DefaultKnownMax
	}
	if now == nil {
		now = time.Now
	}
	return &KnownSources{
		ttl:   ttl,
		max:   max,
		now:   now,
		order: list.New(),
		byKey: make(map[netip.Prefix]*list.Element),
	}
}

// Add registers addr as a known console for ttl.
func (k *KnownSources) Add(addr netip.Addr) {
	if !addr.IsValid() {
		return
	}
	key := prefixKey(addr, 32, 64)
	exp := k.now().Add(k.ttl)

	k.mu.Lock()
	defer k.mu.Unlock()
	if el, ok := k.byKey[key]; ok {
		el.Value.(*knownEntry).expires = exp
		k.order.MoveToBack(el)
		return
	}
	for len(k.byKey) >= k.max {
		front := k.order.Front()
		if front == nil {
			break
		}
		k.order.Remove(front)
		delete(k.byKey, front.Value.(*knownEntry).key)
	}
	el := k.order.PushBack(&knownEntry{key: key, expires: exp})
	k.byKey[key] = el
}

// Has reports whether addr is loopback or has a live known-console entry.
func (k *KnownSources) Has(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return true
	}
	key := prefixKey(addr, 32, 64)
	now := k.now()

	k.mu.Lock()
	defer k.mu.Unlock()
	el, ok := k.byKey[key]
	if !ok {
		return false
	}
	if !el.Value.(*knownEntry).expires.After(now) {
		k.order.Remove(el)
		delete(k.byKey, key)
		return false
	}
	return true
}

// Sweep removes expired entries.
func (k *KnownSources) Sweep() {
	now := k.now()
	k.mu.Lock()
	defer k.mu.Unlock()
	for el := k.order.Front(); el != nil; {
		next := el.Next()
		ent := el.Value.(*knownEntry)
		if !ent.expires.After(now) {
			k.order.Remove(el)
			delete(k.byKey, ent.key)
		}
		el = next
	}
}

// Len returns the number of tracked sources.
func (k *KnownSources) Len() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.byKey)
}

// RateVerdict is the outcome of a per-prefix UDP rate-limit check.
type RateVerdict int

const (
	VerdictPass RateVerdict = iota
	VerdictDrop
	VerdictSlip
)

type rateBucket struct {
	tokens  float64
	last    time.Time
	limited uint64
}

// RateLimiter is a per-prefix UDP token bucket with BIND-style slip.
type RateLimiter struct {
	mu         sync.Mutex
	rate       float64
	burst      float64
	slip       uint64
	v4Bits     int
	v6Bits     int
	maxBuckets int
	now        func() time.Time
	buckets    map[netip.Prefix]*rateBucket
	overflow   *rateBucket
}

// NewRateLimiter creates a per-prefix UDP rate limiter.
func NewRateLimiter(rate, burst float64, slip uint64, maxBuckets int, now func() time.Time) *RateLimiter {
	if maxBuckets <= 0 {
		maxBuckets = DefaultMaxBuckets
	}
	if now == nil {
		now = time.Now
	}
	return &RateLimiter{
		rate:       rate,
		burst:      burst,
		slip:       slip,
		v4Bits:     DefaultIPv4Prefix,
		v6Bits:     DefaultIPv6Prefix,
		maxBuckets: maxBuckets,
		now:        now,
		buckets:    make(map[netip.Prefix]*rateBucket),
		overflow:   &rateBucket{tokens: burst, last: now()},
	}
}

// Check evaluates one UDP query from addr.
func (l *RateLimiter) Check(addr netip.Addr) RateVerdict {
	if !addr.IsValid() {
		return VerdictPass
	}
	key := prefixKey(addr, l.v4Bits, l.v6Bits)
	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= l.maxBuckets {
			b = l.overflow
		} else {
			b = &rateBucket{tokens: l.burst, last: now}
			l.buckets[key] = b
		}
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return VerdictPass
	}
	b.limited++
	if l.slip > 0 && b.limited%l.slip == 0 {
		return VerdictSlip
	}
	return VerdictDrop
}

// Sweep drops buckets idle longer than idle.
func (l *RateLimiter) Sweep(idle time.Duration) {
	cutoff := l.now().Add(-idle)
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, b := range l.buckets {
		if b.last.Before(cutoff) {
			delete(l.buckets, k)
		}
	}
}

// Len returns the number of active prefix buckets.
func (l *RateLimiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

func minimalReply(h dnsmessage.Header, qs *dnsmessage.Question, rcode dnsmessage.RCode, tc bool) []byte {
	rh := dnsmessage.Header{
		ID:               h.ID,
		Response:         true,
		OpCode:           h.OpCode,
		Truncated:        tc,
		RecursionDesired: h.RecursionDesired,
		RCode:            rcode,
	}
	b := dnsmessage.NewBuilder(nil, rh)
	b.EnableCompression()
	if qs != nil {
		if err := b.StartQuestions(); err != nil {
			return nil
		}
		if err := b.Question(*qs); err != nil {
			return nil
		}
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}
