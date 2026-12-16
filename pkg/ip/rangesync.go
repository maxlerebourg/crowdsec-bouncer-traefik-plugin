package ip

import (
	"errors"
	"net"
	"strconv"
	"strings"
	"time"
)

// EncodeSnapshot serializes the live ranges, one per line with their expiry, under a version header.
func EncodeSnapshot(version int64, rs *RangeSet) string {
	var b strings.Builder
	b.WriteString("v ")
	b.WriteString(strconv.FormatInt(version, 10))
	b.WriteByte('\n')
	now := rs.now()
	rs.mu.RLock()
	for _, fam := range []struct {
		f    *rangeFamily
		bits int
	}{{rs.v4, bitsIPv4}, {rs.v6, bitsIPv6}} {
		for l, m := range fam.f.byLen {
			mask := net.CIDRMask(l, fam.bits)
			for key, e := range m {
				if !now.Before(e.expires) {
					continue
				}
				b.WriteString("r ")
				b.WriteString((&net.IPNet{IP: net.IP(key), Mask: mask}).String())
				b.WriteByte(' ')
				b.WriteString(e.value)
				b.WriteByte(' ')
				b.WriteString(strconv.FormatInt(e.expires.Unix(), 10))
				b.WriteByte('\n')
			}
		}
	}
	rs.mu.RUnlock()
	return b.String()
}

// DecodeSnapshot rebuilds the set written by EncodeSnapshot and returns its version.
func DecodeSnapshot(data string) (int64, *RangeSet, error) {
	rs := NewRangeSet()
	lines := strings.Split(data, "\n")
	head := strings.Fields(lines[0])
	if len(head) != 2 || head[0] != "v" {
		return 0, nil, errors.New("rangesync: missing version header")
	}
	version, err := strconv.ParseInt(head[1], 10, 64)
	if err != nil {
		return 0, nil, errors.New("rangesync: invalid version")
	}
	now := rs.now()
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) != 4 || f[0] != "r" {
			continue
		}
		until, convErr := strconv.ParseInt(f[3], 10, 64)
		if convErr != nil {
			continue
		}
		_ = rs.Add(f[1], f[2], time.Unix(until, 0).Sub(now))
	}
	return version, rs, nil
}
