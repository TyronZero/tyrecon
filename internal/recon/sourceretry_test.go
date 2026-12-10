package recon

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestWithSourceRetry(t *testing.T) {
	sourceRetryDelay = time.Millisecond
	t.Cleanup(func() { sourceRetryDelay = 2 * time.Second })
	run := func(errs ...error) (int, error) {
		n := 0
		_, err := withSourceRetry(context.Background(), func() ([]byte, error) {
			e := errs[min(n, len(errs)-1)]
			n++
			return nil, e
		})
		return n, err
	}
	if n, err := run(&httpStatusError{"x", 502}, &httpStatusError{"x", 502}, nil); n != 3 || err != nil {
		t.Fatalf("502 twice then ok: calls=%d err=%v", n, err)
	}
	if n, err := run(&httpStatusError{"x", 498}); n != 3 || err == nil {
		t.Fatalf("persistent 498 must stop after 3 calls: calls=%d err=%v", n, err)
	}
	if n, _ := run(&httpStatusError{"x", 404}); n != 1 {
		t.Fatalf("404 must not be retried: calls=%d", n)
	}
	if n, _ := run(errors.New("dial tcp")); n != 1 {
		t.Fatalf("transport errors keep their own handling: calls=%d", n)
	}
}
