package ip

import (
	"testing"
	"time"
)

func testNow() time.Time {
	return time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
}

func newTestRanges(t *testing.T, decisions ...Range) *Ranges {
	t.Helper()
	r := NewRanges()
	for _, d := range decisions {
		if err := r.Set(d); err != nil {
			t.Fatalf("set %s: %v", d.CIDR, err)
		}
	}
	r.Rebuild(testNow())
	return r
}

func ban(cidr string, d time.Duration) Range {
	return Range{CIDR: cidr, Type: "ban", Value: "t", Expires: testNow().Add(d)}
}

func captcha(cidr string) Range {
	return Range{CIDR: cidr, Type: "captcha", Value: "c", Expires: testNow().Add(time.Hour)}
}

func wantGet(t *testing.T, r *Ranges, ip string, now time.Time, want string) {
	t.Helper()
	got, ok := r.Get(ip, now)
	if got != want || ok != (want != "") {
		t.Fatalf("Get(%s) = %q %v, want %q", ip, got, ok, want)
	}
}

func TestRangesLookup(t *testing.T) {
	r := newTestRanges(t, ban("203.0.113.0/24", time.Hour), ban("2001:db8::/32", time.Hour))
	wantGet(t, r, "203.0.113.77", testNow(), "t")
	wantGet(t, r, "203.0.114.1", testNow(), "")
	// An IPv4-mapped IPv6 address is the same client.
	wantGet(t, r, "::ffff:203.0.113.5", testNow(), "t")
	wantGet(t, r, "2001:db8:1::1", testNow(), "t")
	wantGet(t, r, "2001:db9::1", testNow(), "")
	wantGet(t, r, "not-an-ip", testNow(), "")
}

func TestRangesBanBeatsCaptcha(t *testing.T) {
	r := newTestRanges(t, captcha("198.51.100.0/24"), ban("198.51.0.0/16", time.Hour), captcha("192.0.2.0/24"))
	wantGet(t, r, "198.51.100.9", testNow(), "t")
	wantGet(t, r, "198.51.7.9", testNow(), "t")
	wantGet(t, r, "192.0.2.9", testNow(), "c")
}

func TestRangesExpiry(t *testing.T) {
	r := newTestRanges(t, ban("192.0.2.0/24", time.Minute), captcha("192.0.2.0/24"))
	wantGet(t, r, "192.0.2.1", testNow(), "t")
	later := testNow().Add(2 * time.Minute)
	wantGet(t, r, "192.0.2.1", later, "c")
	r.Rebuild(later)
	if r.Len() != 1 {
		t.Fatalf("len = %d after Rebuild, want the expired decision dropped", r.Len())
	}
}

// TestRangesDeleteKeepsOtherDecisions: LAPI deletes one decision (value as sent, type), not the network.
func TestRangesDeleteKeepsOtherDecisions(t *testing.T) {
	r := newTestRanges(t, ban("192.0.2.17/24", time.Hour), ban("192.0.2.0/24", time.Hour),
		ban("198.51.100.0/24", time.Hour), captcha("198.51.100.0/24"))
	r.Delete("192.0.2.0/24", "ban")
	r.Delete("198.51.100.0/24", "captcha")
	r.Delete("10.0.0.0/8", "ban")
	r.Rebuild(testNow())
	wantGet(t, r, "192.0.2.1", testNow(), "t")
	wantGet(t, r, "198.51.100.1", testNow(), "t")
	r.Delete("192.0.2.17/24", "ban")
	r.Rebuild(testNow())
	wantGet(t, r, "192.0.2.1", testNow(), "")
}

func TestRangesChangesShowAfterRebuild(t *testing.T) {
	r := newTestRanges(t, ban("192.0.2.0/24", time.Hour))
	r.Clear()
	_ = r.Set(ban("198.51.100.0/24", time.Hour))
	wantGet(t, r, "192.0.2.1", testNow(), "t")
	r.Rebuild(testNow())
	wantGet(t, r, "192.0.2.1", testNow(), "")
	wantGet(t, r, "198.51.100.1", testNow(), "t")
}

func TestRangesRejectsBadDecisions(t *testing.T) {
	r := NewRanges()
	if err := r.Set(ban("1.2.3.4", time.Hour)); err == nil {
		t.Fatal("want an error for a bare IP")
	}
	for _, typ := range []string{"", "a b", "ban\nx"} {
		if err := r.Set(Range{CIDR: "192.0.2.0/24", Type: typ, Value: "t", Expires: testNow().Add(time.Hour)}); err == nil {
			t.Fatalf("type %q: want an error", typ)
		}
	}
}

func TestRangesSnapshot(t *testing.T) {
	r := newTestRanges(t, ban("203.0.113.9/24", time.Hour), Range{CIDR: "203.0.113.0/24", Type: "throttle", Value: "t", Expires: testNow().Add(time.Hour)},
		captcha("2001:db8::/32"), ban("198.51.100.0/24", time.Minute))
	later := testNow().Add(2 * time.Minute)
	got := NewRanges()
	if err := got.Decode(r.Encode("42"), "42", later); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Len() != 3 {
		t.Fatalf("len = %d, want 3: the expired range is dropped", got.Len())
	}
	wantGet(t, got, "203.0.113.5", later, "t")
	wantGet(t, got, "2001:db8::1", later, "c")
	got.Delete("203.0.113.9/24", "ban")
	got.Rebuild(later)
	wantGet(t, got, "203.0.113.5", later, "t")
}

func TestRangesDecodeRejectsGarbage(t *testing.T) {
	r := newTestRanges(t, ban("192.0.2.0/24", time.Hour))
	// Data of another version is rejected too: it may be what a failed write left behind.
	for _, data := range []string{"", "garbage", r.Encode("2"), snapshotHeader + "1\n192.0.2.0/24 ban t\n", snapshotHeader + "1\n192.0.2.0/24 ban t x\n"} {
		if err := r.Decode(data, "1", testNow()); err == nil {
			t.Fatalf("%q: want an error", data)
		}
	}
	wantGet(t, r, "192.0.2.1", testNow(), "t")
}
