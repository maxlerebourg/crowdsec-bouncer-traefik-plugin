package ip

import (
	"testing"
	"time"
)

func TestSnapshotRoundTrip(t *testing.T) {
	now := time.Now()
	rs := newTestSet(&now)
	_ = rs.Add("203.0.113.0/24", "ban", "t", time.Hour)
	_ = rs.Add("203.0.113.9/24", "throttle", "t", time.Hour)
	_ = rs.Add("2001:db8::/32", "captcha", "c", 2*time.Hour)
	_ = rs.Add("198.51.100.0/24", "ban", "t", time.Minute)
	now = now.Add(2 * time.Minute)
	version, got, err := DecodeSnapshot(EncodeSnapshot(7, rs))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if version != 7 {
		t.Fatalf("version = %d, want 7", version)
	}
	if got.Len() != 3 {
		t.Fatalf("len = %d, want 3: the expired range is not written", got.Len())
	}
	got.Delete("203.0.113.0/24", "ban")
	if _, ok := got.Get("203.0.113.5"); !ok {
		t.Fatal("the decoded set lost the second decision on the network")
	}
	if v, ok := got.Get("203.0.113.5"); !ok || v != "t" {
		t.Fatalf("v4 = %q %v", v, ok)
	}
	if v, ok := got.Get("2001:db8::1"); !ok || v != "c" {
		t.Fatalf("v6 = %q %v", v, ok)
	}
}

func TestDecodeSnapshotNeedsAVersion(t *testing.T) {
	for _, data := range []string{"", "r 203.0.113.0/24 t 1\n", "v x\n"} {
		if _, _, err := DecodeSnapshot(data); err == nil {
			t.Fatalf("%q: want an error", data)
		}
	}
}
