package waf

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPoolCollapsesConcurrentSolves(t *testing.T) {
	p := NewPool(time.Minute, time.Second, 16)
	var calls atomic.Int32

	fn := func(context.Context) (*Result, error) {
		calls.Add(1)
		time.Sleep(40 * time.Millisecond)
		return &Result{Token: "shared-token"}, nil
	}

	const n = 24
	var wg sync.WaitGroup
	tokens := make([]string, n)
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			res, _, err := p.Do(context.Background(), "key", fn)
			if res != nil {
				tokens[i] = res.Token
			}
			errs[i] = err
		}(i)
	}
	wg.Wait()

	if calls.Load() != 1 {
		t.Fatalf("solve ran %d times, want 1", calls.Load())
	}
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("goroutine %d: %v", i, errs[i])
		}
		if tokens[i] != "shared-token" {
			t.Fatalf("goroutine %d token = %q", i, tokens[i])
		}
	}
}

func TestPoolCachesUntilTTL(t *testing.T) {
	p := NewPool(time.Minute, time.Minute, 16)
	now := time.Unix(1700000000, 0)
	p.now = func() time.Time { return now }

	var calls atomic.Int32
	fn := func(context.Context) (*Result, error) {
		calls.Add(1)
		return &Result{Token: "t"}, nil
	}

	if _, cached, _ := p.Do(context.Background(), "k", fn); cached {
		t.Fatal("first call reported cached")
	}
	if _, cached, _ := p.Do(context.Background(), "k", fn); !cached {
		t.Fatal("second call was not cached")
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d", calls.Load())
	}

	now = now.Add(time.Minute + time.Second)
	if _, cached, _ := p.Do(context.Background(), "k", fn); cached {
		t.Fatal("expired entry reported cached")
	}
	if calls.Load() != 2 {
		t.Fatalf("calls after expiry = %d, want 2", calls.Load())
	}
}

func TestPoolNegativeCache(t *testing.T) {
	p := NewPool(time.Minute, 30*time.Second, 16)
	now := time.Unix(1700000000, 0)
	p.now = func() time.Time { return now }

	var calls atomic.Int32
	boom := errors.New("boom")
	fn := func(context.Context) (*Result, error) {
		calls.Add(1)
		return nil, boom
	}

	if _, _, err := p.Do(context.Background(), "k", fn); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if _, cached, err := p.Do(context.Background(), "k", fn); !cached || !errors.Is(err, boom) {
		t.Fatalf("cached = %v, err = %v", cached, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", calls.Load())
	}

	now = now.Add(31 * time.Second)
	if _, _, err := p.Do(context.Background(), "k", fn); !errors.Is(err, boom) {
		t.Fatalf("after negative TTL err = %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", calls.Load())
	}
}

func TestPoolInvalidate(t *testing.T) {
	p := NewPool(time.Minute, time.Minute, 16)
	var calls atomic.Int32
	fn := func(context.Context) (*Result, error) {
		calls.Add(1)
		return &Result{Token: "t"}, nil
	}
	p.Do(context.Background(), "k", fn)
	p.Invalidate("k")
	p.Do(context.Background(), "k", fn)
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", calls.Load())
	}
}

func TestPoolEvictionKeepsBound(t *testing.T) {
	p := NewPool(time.Minute, time.Minute, 2)
	fn := func(context.Context) (*Result, error) { return &Result{Token: "t"}, nil }
	for _, k := range []string{"a", "b", "c", "d"} {
		p.Do(context.Background(), k, fn)
	}
	if got := p.Len(); got > 2 {
		t.Fatalf("pool holds %d entries, want <= 2", got)
	}
}

func TestPoolWaiterHonoursContext(t *testing.T) {
	p := NewPool(time.Minute, time.Minute, 4)
	start := make(chan struct{})
	release := make(chan struct{})
	fn := func(context.Context) (*Result, error) {
		close(start)
		<-release
		return &Result{Token: "t"}, nil
	}

	go p.Do(context.Background(), "k", fn)
	<-start

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, cached, err := p.Do(ctx, "k", fn)
	if !cached {
		t.Fatal("waiter did not join the in-flight call")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	close(release)
}

func TestPoolKey(t *testing.T) {
	a := PoolKey("https://example.com/login", "windows-chrome", "user:pass@1.2.3.4:8080", "")
	b := PoolKey("https://example.com/other", "windows-chrome", "user:pass@1.2.3.4:8080", "")
	if a != b {
		t.Fatal("same host/profile/proxy produced different keys")
	}
	c := PoolKey("https://example.com/login", "mac-chrome", "user:pass@1.2.3.4:8080", "")
	if a == c {
		t.Fatal("profile was not part of the key")
	}
	if len(a) > 160 {
		t.Fatalf("key too long: %d", len(a))
	}
	if containsCredential(a, "user:pass") {
		t.Fatalf("key leaks proxy credentials: %s", a)
	}
}

func containsCredential(key, cred string) bool {
	for i := 0; i+len(cred) <= len(key); i++ {
		if key[i:i+len(cred)] == cred {
			return true
		}
	}
	return false
}
