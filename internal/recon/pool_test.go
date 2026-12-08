package recon

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestForEachBoundsConcurrencyAndCoversAll(t *testing.T) {
	var cur, peak, total atomic.Int32
	forEach(context.Background(), 40, 4, 0, func(context.Context, int) {
		n := cur.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(2 * time.Millisecond)
		total.Add(1)
		cur.Add(-1)
	})
	if total.Load() != 40 || peak.Load() > 4 {
		t.Fatalf("total=%d peak=%d", total.Load(), peak.Load())
	}
}

func TestForEachRateLimitsAndHonorsCancel(t *testing.T) {
	start := time.Now()
	forEach(context.Background(), 10, 8, 100, func(context.Context, int) {})
	if time.Since(start) < 80*time.Millisecond { // 10 starts at 100/s need about 100ms
		t.Fatalf("rate limit ignored: %v", time.Since(start))
	}
	ctx, cancel := context.WithCancel(context.Background())
	var ran atomic.Int32
	forEach(ctx, 1000, 1, 0, func(context.Context, int) {
		if ran.Add(1) == 3 {
			cancel()
		}
	})
	if ran.Load() > 5 {
		t.Fatalf("kept starting after cancel: %d", ran.Load())
	}
}
