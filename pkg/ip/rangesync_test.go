package ip

import (
	"testing"
	"time"
)

func TestSnapshotRoundTrip(t *testing.T) {
	now := time.Now()
	rs := newTestSet(&now)
	_ = rs.Add("203.0.113.0/24", "t", time.Hour)
	_ = rs.Add("2001:db8::/32", "c", 2*time.Hour)
	_ = rs.Add("198.51.100.0/24", "t", time.Minute)
	now = now.Add(2 * time.Minute)
	version, got, err := DecodeSnapshot(EncodeSnapshot(7, rs))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if version != 7 {
		t.Fatalf("version = %d, want 7", version)
	}
	if got.Len() != 2 {
		t.Fatalf("len = %d, want 2: the expired range is not written", got.Len())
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
