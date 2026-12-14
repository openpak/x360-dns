// x360-dns answers Xbox Live hostnames with OpenPak's boxes and recurses other
// names only for known consoles (never an open resolver).
package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/openpak/x360-dns/internal/dns"
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func envInt(k string, d int) int {
	v := os.Getenv(k)
	if v == "" {
		return d
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return d
	}
	return n
}

func envFloat(k string, d float64) float64 {
	v := os.Getenv(k)
	if v == "" {
		return d
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f < 0 {
		return d
	}
	return f
}

func main() {
	hosts, err := dns.LoadHosts(os.Getenv("X360_DNS_HOSTS"))
	if err != nil {
		log.Fatal(err)
	}
	recursion := dns.ParseRecursion(os.Getenv("X360_DNS_RECURSION"))
	knownTTL := time.Duration(envInt("X360_DNS_KNOWN_TTL", int(dns.DefaultKnownTTL/time.Second))) * time.Second
	knownMax := envInt("X360_DNS_KNOWN_MAX", dns.DefaultKnownMax)
	rate := envFloat("X360_DNS_RATE", dns.DefaultRate)
	burst := envFloat("X360_DNS_BURST", dns.DefaultBurst)
	slip := uint64(envInt("X360_DNS_SLIP", dns.DefaultSlip))
	maxBuckets := envInt("X360_DNS_MAX_BUCKETS", dns.DefaultMaxBuckets)
	maxUDP := envInt("X360_DNS_RECURSIVE_MAX_UDP", dns.DefaultRecursiveMaxUDP)

	s := &dns.Server{
		Hosts:           hosts,
		Upstream:        env("X360_DNS_UPSTREAM", "1.1.1.1:53"),
		TTL:             30,
		Recursion:       recursion,
		Known:           dns.NewKnownSources(knownTTL, knownMax, nil),
		Limiter:         dns.NewRateLimiter(rate, burst, slip, maxBuckets, nil),
		RecursiveMaxUDP: maxUDP,
	}
	addr := env("X360_DNS_ADDR", ":53")
	log.Printf("x360-dns on %s, %d names, recursion=%s, upstream=%s", addr, len(hosts), s.Recursion, s.Upstream)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := s.ServeContext(ctx, addr); err != nil {
		log.Fatal(err)
	}
}
