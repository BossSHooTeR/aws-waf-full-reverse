package waf

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Pool keeps solved tokens around and collapses concurrent solves for the same
// site, profile and exit into one. AWS WAF tokens are valid for hours; solving
// once per request is pure waste and it also multiplies the traffic the
// verifier sees from one IP.
type Pool struct {
	ttl      time.Duration
	negative time.Duration
	max      int
	now      func() time.Time
	mu       sync.Mutex
	entries  map[string]entry
	inflight map[string]*flight
}

type entry struct {
	result  *Result
	err     error
	expires time.Time
}

type flight struct {
	done   chan struct{}
	result *Result
	err    error
}

// NewPool builds a token pool. ttl is how long a token is reused, negativeTTL
// how long a failure is remembered, and max bounds the number of entries.
func NewPool(ttl, negativeTTL time.Duration, max int) *Pool {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if negativeTTL <= 0 {
		negativeTTL = 30 * time.Second
	}
	if max <= 0 {
		max = 4096
	}
	return &Pool{
		ttl:      ttl,
		negative: negativeTTL,
		max:      max,
		now:      time.Now,
		entries:  make(map[string]entry),
		inflight: make(map[string]*flight),
	}
}

// Do returns a cached result when one is valid, joins an in-flight solve when
// one exists, or runs fn. cached reports that no solve was started by this
// call.
func (p *Pool) Do(ctx context.Context, key string, fn func(context.Context) (*Result, error)) (*Result, bool, error) {
	now := p.now()

	p.mu.Lock()
	if e, ok := p.entries[key]; ok {
		if now.Before(e.expires) {
			p.mu.Unlock()
			return e.result, true, e.err
		}
		delete(p.entries, key)
	}
	if f, ok := p.inflight[key]; ok {
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, true, ctx.Err()
		case <-f.done:
			return f.result, true, f.err
		}
	}
	f := &flight{done: make(chan struct{})}
	p.inflight[key] = f
	p.mu.Unlock()

	result, err := fn(ctx)

	p.mu.Lock()
	delete(p.inflight, key)
	expires := p.now().Add(p.ttl)
	if err != nil {
		expires = p.now().Add(p.negative)
	}
	p.entries[key] = entry{result: result, err: err, expires: expires}
	p.evictLocked(p.now())
	p.mu.Unlock()

	f.result = result
	f.err = err
	close(f.done)
	return result, false, err
}

// Invalidate drops a key, for example when the caller got a 403 back from the
// site despite the token.
func (p *Pool) Invalidate(key string) {
	p.mu.Lock()
	delete(p.entries, key)
	p.mu.Unlock()
}

// Len returns the number of live and expired entries currently held.
func (p *Pool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.entries)
}

// evictLocked removes expired entries first, then the closest-to-expiry ones
// until the pool is under the bound. Called with p.mu held.
func (p *Pool) evictLocked(now time.Time) {
	if len(p.entries) <= p.max {
		return
	}
	for k, e := range p.entries {
		if !now.Before(e.expires) {
			delete(p.entries, k)
		}
	}
	for len(p.entries) > p.max {
		var (
			oldestKey string
			oldest    time.Time
		)
		for k, e := range p.entries {
			if oldestKey == "" || e.expires.Before(oldest) {
				oldestKey, oldest = k, e.expires
			}
		}
		delete(p.entries, oldestKey)
	}
}

// PoolKey builds a stable cache key. Proxy credentials are hashed so the key
// never carries them into logs or dumps.
func PoolKey(pageURL, profile, proxy, domain string) string {
	host := strings.ToLower(pageURL)
	if u, err := url.Parse(pageURL); err == nil && u.Hostname() != "" {
		host = strings.ToLower(u.Hostname())
	}
	sum := sha256.Sum256([]byte(proxy))
	return fmt.Sprintf("%s|%s|%s|%s", host, profile, hex.EncodeToString(sum[:6]), strings.ToLower(domain))
}
