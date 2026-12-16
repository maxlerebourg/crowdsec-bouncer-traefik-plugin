package ip

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// banValue mirrors cache.BannedValue: a ban wins over a captcha.
	banValue       = "t"
	snapshotHeader = "crowdsec-ranges "
)

// Range is one Range-scope decision, as LAPI sent it.
type Range struct {
	CIDR    string
	Type    string
	Value   string // remediation: "t" for a ban, "c" for a captcha
	Expires time.Time
}

// Ranges holds the live Range decisions and an index to find those containing an IP.
// Set, Delete and Clear change the decisions; Rebuild makes the changes visible to Get.
type Ranges struct {
	mu        sync.Mutex       // guards decisions, held by the stream update
	decisions map[string]Range // keyed by CIDR and type, as LAPI deduplicates decisions
	indexMu   sync.RWMutex     // guards index, held briefly by requests
	index     rangeIndex
}

// NewRanges returns an empty set.
func NewRanges() *Ranges {
	return &Ranges{decisions: map[string]Range{}, index: buildIndex(nil)}
}

// Set adds or replaces a decision.
func (r *Ranges) Set(d Range) error {
	if _, _, err := net.ParseCIDR(d.CIDR); err != nil {
		return fmt.Errorf("invalid range %q: %w", d.CIDR, err)
	}
	// The shared text has one "cidr type value expires" line per decision.
	if len(strings.Fields(d.Type)) != 1 || len(strings.Fields(d.Value)) != 1 {
		return fmt.Errorf("invalid range %q: type %q", d.CIDR, d.Type)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.decisions[d.CIDR+" "+d.Type] = d
	return nil
}

// Delete removes a decision; other decisions on the same network stay.
func (r *Ranges) Delete(cidr, decisionType string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.decisions, cidr+" "+decisionType)
}

// Clear removes every decision.
func (r *Ranges) Clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.decisions = map[string]Range{}
}

// Len is the number of decisions.
func (r *Ranges) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.decisions)
}

// Rebuild drops expired decisions and swaps in an index of the others.
func (r *Ranges) Rebuild(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	live := make([]Range, 0, len(r.decisions))
	for key, d := range r.decisions {
		if now.Before(d.Expires) {
			live = append(live, d)
		} else {
			delete(r.decisions, key)
		}
	}
	index := buildIndex(live)
	r.indexMu.Lock()
	r.index = index
	r.indexMu.Unlock()
}

// Get returns the remediation of the live ranges containing ip: a ban if any, else a captcha.
func (r *Ranges) Get(ipStr string, now time.Time) (string, bool) {
	r.indexMu.RLock()
	index := r.index
	r.indexMu.RUnlock()
	return index.get(ipStr, now)
}

// Encode writes the decisions as text: a header with version, then one "cidr type value expires" line each.
func (r *Ranges) Encode(version string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var b strings.Builder
	b.WriteString(snapshotHeader + version + "\n")
	for _, d := range r.decisions {
		b.WriteString(d.CIDR + " " + d.Type + " " + d.Value + " " + strconv.FormatInt(d.Expires.Unix(), 10) + "\n")
	}
	return b.String()
}

// Decode replaces the decisions with those written by Encode, rebuilds the index and returns the version.
// On error the decisions are left unchanged.
func (r *Ranges) Decode(data string, now time.Time) (string, error) {
	lines := strings.Split(data, "\n")
	version, ok := strings.CutPrefix(lines[0], snapshotHeader)
	if !ok {
		return "", errors.New("ranges: not a range snapshot")
	}
	decisions := map[string]Range{}
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 4 {
			return "", fmt.Errorf("ranges: bad line %q", line)
		}
		expires, err := strconv.ParseInt(f[3], 10, 64)
		if err != nil {
			return "", fmt.Errorf("ranges: bad line %q", line)
		}
		decisions[f[0]+" "+f[1]] = Range{CIDR: f[0], Type: f[1], Value: f[2], Expires: time.Unix(expires, 0)}
	}
	r.mu.Lock()
	r.decisions = decisions
	r.mu.Unlock()
	r.Rebuild(now)
	return version, nil
}

// rangeIndex groups ranges by prefix length, then by network address: finding those
// containing an IP costs one map read per prefix length in use, whatever their number.
type rangeIndex struct {
	v4 rangeTable
	v6 rangeTable
}

type rangeTable struct {
	lens  []int                      // prefix lengths in use, longest first
	byLen map[int]map[string][]Range // prefix length -> network address -> its decisions
}

func buildIndex(ranges []Range) rangeIndex {
	index := rangeIndex{
		v4: rangeTable{byLen: map[int]map[string][]Range{}},
		v6: rangeTable{byLen: map[int]map[string][]Range{}},
	}
	for _, d := range ranges {
		_, network, err := net.ParseCIDR(d.CIDR)
		if err != nil {
			continue
		}
		ones, bits := network.Mask.Size()
		table := &index.v6
		if bits == net.IPv4len*8 {
			table = &index.v4
		}
		if table.byLen[ones] == nil {
			table.byLen[ones] = map[string][]Range{}
			table.lens = append(table.lens, ones)
		}
		key := string(network.IP)
		table.byLen[ones][key] = append(table.byLen[ones][key], d)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(index.v4.lens)))
	sort.Sort(sort.Reverse(sort.IntSlice(index.v6.lens)))
	return index
}

func (index rangeIndex) get(ipStr string, now time.Time) (string, bool) {
	parsed := net.ParseIP(ipStr)
	if parsed == nil {
		return "", false
	}
	table := index.v6
	addr := parsed.To16()
	if v4 := parsed.To4(); v4 != nil {
		table = index.v4
		addr = v4
	}
	found := ""
	for _, l := range table.lens {
		network := addr.Mask(net.CIDRMask(l, len(addr)*8))
		for _, d := range table.byLen[l][string(network)] {
			if !now.Before(d.Expires) {
				continue
			}
			if d.Value == banValue {
				return banValue, true
			}
			found = d.Value
		}
	}
	return found, found != ""
}
