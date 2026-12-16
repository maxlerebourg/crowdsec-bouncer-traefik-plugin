package ip

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

// EncodeSnapshot serializes the live range decisions, one per line with their expiry, under a version header.
func EncodeSnapshot(version int64, rs *RangeSet) string {
	var b strings.Builder
	b.WriteString("v ")
	b.WriteString(strconv.FormatInt(version, 10))
	b.WriteByte('\n')
	now := rs.now()
	rs.mu.RLock()
	for _, fam := range []*rangeFamily{rs.v4, rs.v6} {
		for _, m := range fam.byLen {
			for _, entry := range m {
				for _, d := range entry {
					if !now.Before(d.expires) {
						continue
					}
					b.WriteString("r ")
					b.WriteString(d.cidr)
					b.WriteByte(' ')
					b.WriteString(d.decisionType)
					b.WriteByte(' ')
					b.WriteString(d.value)
					b.WriteByte(' ')
					b.WriteString(strconv.FormatInt(d.expires.Unix(), 10))
					b.WriteByte('\n')
				}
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
		if len(f) != 5 || f[0] != "r" {
			continue
		}
		until, convErr := strconv.ParseInt(f[4], 10, 64)
		if convErr != nil {
			continue
		}
		_ = rs.Add(f[1], f[2], f[3], time.Unix(until, 0).Sub(now))
	}
	return version, rs, nil
}
