// Package ip implements utility routines to manipulate IP and CIDR.
// It allows searching an IP on a list, and find if an IP is part of a list of CIDR.
package ip

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
)

const maxCheckers = 16

//nolint:gochecknoglobals
var (
	checkersMu sync.Mutex
	checkers   = map[string]*Checker{}
)

// CHECKER

// Checker allows to check that addresses are in a trusted IPs.
type Checker struct {
	authorizedIPs    []*net.IP
	authorizedIPsNet []*net.IPNet
}

// NewChecker returns the Checker of a list of CIDR-Strings to trusted IPs, shared between calls with the same list.
func NewChecker(log *slog.Logger, trustedIPs []string) (*Checker, error) {
	key := strings.Join(trustedIPs, ",")
	if strings.Count(key, ",") != len(trustedIPs)-1 {
		return newChecker(log, trustedIPs)
	}

	checkersMu.Lock()
	defer checkersMu.Unlock()
	if checker, ok := checkers[key]; ok {
		return checker, nil
	}

	checker, err := newChecker(log, trustedIPs)
	if err != nil {
		return nil, err
	}
	if len(checkers) >= maxCheckers {
		checkers = map[string]*Checker{}
	}
	checkers[key] = checker
	return checker, nil
}

func newChecker(log *slog.Logger, trustedIPs []string) (*Checker, error) {
	checker := &Checker{}

	for _, ipMaskRaw := range trustedIPs {
		ipMask := strings.TrimSpace(ipMaskRaw)
		if ipAddr := net.ParseIP(ipMask); ipAddr != nil {
			checker.authorizedIPs = append(checker.authorizedIPs, &ipAddr)
			log.Debug(fmt.Sprintf("IP %v is trusted", ipAddr))
			continue
		}

		_, ipAddr, err := net.ParseCIDR(ipMask)
		if err != nil {
			return nil, fmt.Errorf("parsing CIDR trusted IPs: %w", err)
		}
		checker.authorizedIPsNet = append(checker.authorizedIPsNet, ipAddr)
		log.Debug(fmt.Sprintf("IP network %v is trusted", ipAddr))
	}

	return checker, nil
}

// Contains checks if provided address is in the trusted IPs.
func (ip *Checker) Contains(addr string) (bool, error) {
	if len(addr) == 0 {
		return false, errors.New("Contains:noAddress")
	}

	ipAddr, err := parseIP(addr)
	if err != nil {
		return false, fmt.Errorf("Contains:parseAddress addr:%s %w", addr, err)
	}

	return ip.ContainsIP(ipAddr), nil
}

// ContainsIP checks if provided address is in the trusted IPs.
func (ip *Checker) ContainsIP(addr net.IP) bool {
	for _, authorizedIP := range ip.authorizedIPs {
		if authorizedIP.Equal(addr) {
			return true
		}
	}

	for _, authorizedNet := range ip.authorizedIPsNet {
		if authorizedNet.Contains(addr) {
			return true
		}
	}

	return false
}

func parseIP(addr string) (net.IP, error) {
	userIP := net.ParseIP(addr)
	if userIP == nil {
		return nil, fmt.Errorf("parseIP:parseAddress %s", addr)
	}

	return userIP, nil
}

// STRATEGY

// PoolStrategy is a strategy based on an IP Checker.
// It allows to check whether addresses are in a given pool of IPs.
type PoolStrategy struct {
	Checker *Checker
}

// GetIP checks the list of Forwarded IPs (most recent first) against the
// Checker pool of IPs. It returns the first IP that is not in the pool, or the
// empty string otherwise.
func (s *PoolStrategy) getIP(req *http.Request, customHeader string) string {
	if s.Checker == nil {
		return ""
	}

	xff := req.Header.Get(customHeader)

	xffs := strings.Split(xff, ",")

	for i := len(xffs) - 1; i >= 0; i-- {
		xffTrimmed := removeIPv6Zone(strings.TrimSpace(xffs[i]))
		if len(xffTrimmed) == 0 {
			continue
		}
		if contain, _ := s.Checker.Contains(xffTrimmed); !contain {
			return xffTrimmed
		}
	}

	return ""
}

func (s *PoolStrategy) trustsPeer(peerIP string) bool {
	if s.Checker == nil {
		return false
	}
	if len(s.Checker.authorizedIPs) == 0 && len(s.Checker.authorizedIPsNet) == 0 {
		return true
	}
	trusted, _ := s.Checker.Contains(peerIP)
	return trusted
}

// GetRemoteIP returns the first IP of the custom header that is not in the pool when the peer is trusted, or the peer IP otherwise, in canonical form so that it matches the cache keys.
func GetRemoteIP(req *http.Request, strategy *PoolStrategy, customHeader string) (string, error) {
	peerIP, err := GetRemoteAddrIP(req.RemoteAddr)
	if err != nil {
		return "", err
	}
	if !strategy.trustsPeer(peerIP) {
		return canonicalOrRaw(peerIP), nil
	}
	if remoteIP := strategy.getIP(req, customHeader); len(remoteIP) != 0 {
		return canonicalOrRaw(remoteIP), nil
	}
	return canonicalOrRaw(peerIP), nil
}

// Canonical returns the canonical text of an IP address, with IPv4-mapped addresses unmapped, or "" when addr is not an IP.
func Canonical(addr string) string {
	parsed := net.ParseIP(addr)
	if parsed == nil {
		return ""
	}
	return parsed.String()
}

func canonicalOrRaw(addr string) string {
	if canonical := Canonical(addr); canonical != "" {
		return canonical
	}
	return addr
}

// GetRemoteAddrIP returns the IP of a host:port address, without its IPv6 zone.
func GetRemoteAddrIP(remoteAddr string) (string, error) {
	remoteIP, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return "", fmt.Errorf("GetRemoteIP:extractIP: %w", err)
	}
	return removeIPv6Zone(remoteIP), nil
}

func removeIPv6Zone(addr string) string {
	if before, _, found := strings.Cut(addr, "%"); found {
		return before
	}
	return addr
}
