package crowdsec_bouncer_traefik_plugin //nolint:revive,stylecheck

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cache "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pkg/cache"
	captcha "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pkg/captcha"
	configuration "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	ip "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pkg/ip"
	logger "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

const rangeStreamBody = `{
	"deleted": [{"type": "ban", "scope": "Range", "value": "198.51.100.0/24", "duration": "-1s"}],
	"new": [
		{"type": "ban", "scope": "Range", "value": "203.0.113.0/24", "duration": "1h"},
		{"type": "ban", "scope": "Ip", "value": "192.0.2.10", "duration": "1h"}
	]
}`

// resetRanges empties the shared range decisions for this test and after it.
func resetRanges(t *testing.T) {
	t.Helper()
	reset := func() {
		rangeDecisions.Clear()
		rangeDecisions.Rebuild(time.Now())
		rangesVersion = ""
	}
	reset()
	t.Cleanup(reset)
}

func addTestRange(t *testing.T, cidr string) {
	t.Helper()
	if err := rangeDecisions.Set(ip.Range{CIDR: cidr, Type: "ban", Value: cache.BannedValue, Expires: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	rangeDecisions.Rebuild(time.Now())
}

func inRange(ipStr string) bool {
	_, ok := rangeDecisions.Get(ipStr, time.Now())
	return ok
}

func setStartup(t *testing.T, startup bool) {
	t.Helper()
	previous := isCrowdsecStreamStartup
	isCrowdsecStreamStartup = startup
	t.Cleanup(func() { isCrowdsecStreamStartup = previous })
}

// newRangeStreamBouncer returns a stream-mode bouncer against a mock LAPI
// that serves body and records the query string of each stream request.
func newRangeStreamBouncer(t *testing.T, ranges bool, body string, gotQuery *atomic.Value) *Bouncer {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery.Store(r.URL.RawQuery)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	serverURL, _ := url.Parse(server.URL)
	log := logger.New("ERROR", "")
	cacheClient := &cache.Client{}
	cacheClient.New(log, false, "", nil, "", "")
	// The local cache is process-wide and test order is not fixed (yaegi
	// randomizes it): drop the stream lease and every key these tests use.
	keys := []string{
		cacheTimeoutKey, "192.0.2.10", "192.0.2.20", "192.0.2.30", "192.0.2.40",
		"203.0.113.0/24", "198.51.100.0/24", rangesVersionKey, rangesDataKey,
	}
	clearKeys := func() {
		for _, key := range keys {
			cacheClient.Delete(key)
		}
	}
	clearKeys()
	t.Cleanup(clearKeys)
	resetRanges(t)
	gotQuery.Store("")
	return &Bouncer{
		crowdsecScheme:      serverURL.Scheme,
		crowdsecHost:        serverURL.Host,
		crowdsecHeader:      "X-Api-Key",
		crowdsecStreamRoute: "/v1/decisions/stream",
		crowdsecMode:        configuration.StreamMode,
		updateInterval:      60,
		httpClient:          server.Client(),
		cacheClient:         cacheClient,
		log:                 log,
		streamRanges:        ranges,
	}
}

func TestHandleStreamCacheRanges(t *testing.T) {
	var q atomic.Value
	bouncer := newRangeStreamBouncer(t, true, rangeStreamBody, &q)
	addTestRange(t, "198.51.100.0/24")
	setStartup(t, false)

	if err := handleStreamCache(bouncer); err != nil {
		t.Fatalf("handleStreamCache: %v", err)
	}
	if got, _ := q.Load().(string); !strings.Contains(got, "scopes=ip%2Crange") && !strings.Contains(got, "scopes=ip,range") {
		t.Fatalf("stream query = %q, want scopes=ip,range", got)
	}
	if !inRange("203.0.113.9") {
		t.Fatal("new range not stored")
	}
	if inRange("198.51.100.9") {
		t.Fatal("deleted range still matches")
	}
	if got, err := bouncer.cacheClient.Get("192.0.2.10"); err != nil || got != cache.BannedValue {
		t.Fatalf("ip decision not cached: %q %v", got, err)
	}
	if _, err := bouncer.cacheClient.Get("203.0.113.0/24"); err == nil {
		t.Fatal("range decision leaked into the IP cache")
	}
}

// TestHandleStreamCacheRangesOff: without the option the stream query and
// the cache behave as before (no scopes parameter, no range decisions).
func TestHandleStreamCacheRangesOff(t *testing.T) {
	var q atomic.Value
	bouncer := newRangeStreamBouncer(t, false, rangeStreamBody, &q)
	if err := handleStreamCache(bouncer); err != nil {
		t.Fatalf("handleStreamCache: %v", err)
	}
	if got, _ := q.Load().(string); strings.Contains(got, "scopes") {
		t.Fatalf("stream query = %q, want no scopes", got)
	}
	if rangeDecisions.Len() != 0 {
		t.Fatalf("%d range decisions with ranges disabled", rangeDecisions.Len())
	}
}

// TestHandleStreamCacheRangesStartupResync: a startup pull is a full list,
// so ranges deleted while the stream was down must not survive it.
func TestHandleStreamCacheRangesStartupResync(t *testing.T) {
	var q atomic.Value
	bouncer := newRangeStreamBouncer(t, true, `{"deleted": [], "new": [
		{"type": "ban", "scope": "Range", "value": "203.0.113.0/24", "duration": "1h"}]}`, &q)
	addTestRange(t, "192.0.2.0/24")
	setStartup(t, true)

	if err := handleStreamCache(bouncer); err != nil {
		t.Fatalf("handleStreamCache: %v", err)
	}
	if got, _ := q.Load().(string); !strings.Contains(got, "startup=true") {
		t.Fatalf("stream query = %q, want startup=true", got)
	}
	if inRange("192.0.2.1") {
		t.Fatal("stale range survived the startup resync")
	}
	if !inRange("203.0.113.1") {
		t.Fatal("range from the startup pull missing")
	}
}

const oneRangeBody = `{"new":[{"value":"203.0.113.0/24","type":"ban","scope":"Range","duration":"1h"}],"deleted":[]}`

// TestHandleStreamCacheSharesRanges: the lease holder publishes its ranges, another instance loads them.
func TestHandleStreamCacheSharesRanges(t *testing.T) {
	var q atomic.Value
	bouncer := newRangeStreamBouncer(t, true, oneRangeBody, &q)
	bouncer.redisRanges = true
	if err := handleStreamCache(bouncer); err != nil {
		t.Fatalf("lease holder: %v", err)
	}
	published := rangesVersion
	if v, err := bouncer.cacheClient.Get(rangesVersionKey); err != nil || v != published || v == "" {
		t.Fatalf("version = %q %v, want %q", v, err, published)
	}
	// Another instance: no ranges yet, and the lease is taken, so it loads the shared ones.
	rangeDecisions.Clear()
	rangeDecisions.Rebuild(time.Now())
	rangesVersion = ""
	q.Store("")
	if err := handleStreamCache(bouncer); err != nil {
		t.Fatalf("follower: %v", err)
	}
	if got, _ := q.Load().(string); got != "" {
		t.Fatalf("follower pulled the stream: %q", got)
	}
	if !inRange("203.0.113.9") || rangesVersion != published {
		t.Fatalf("follower: in range %v, version %q, want %q", inRange("203.0.113.9"), rangesVersion, published)
	}
}

func TestHandleStreamCacheKeepsSharedRangesWithoutRangeChanges(t *testing.T) {
	var q atomic.Value
	bouncer := newRangeStreamBouncer(t, true, `{"new":[{"value":"192.0.2.10","type":"ban","scope":"Ip","duration":"1h"}],"deleted":[]}`, &q)
	bouncer.redisRanges = true
	setStartup(t, false)
	publishRanges(bouncer, "")
	published := rangesVersion
	if err := handleStreamCache(bouncer); err != nil {
		t.Fatalf("pull: %v", err)
	}
	if v, _ := bouncer.cacheClient.Get(rangesVersionKey); v != published {
		t.Fatalf("version = %q: an Ip-only delta republished the ranges", v)
	}
}

// TestHandleStreamCacheRepublishesUnreadableRanges: corrupt or evicted shared ranges never fail
// the pull; the lease holder pulls everything and publishes them again.
func TestHandleStreamCacheRepublishesUnreadableRanges(t *testing.T) {
	for _, c := range []struct {
		name, version, data string
	}{
		{"corrupt", "5", "garbage"},
		{"older data", "5", ip.NewRanges().Encode("4")},
		{"evicted", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			var q atomic.Value
			bouncer := newRangeStreamBouncer(t, true, oneRangeBody, &q)
			bouncer.redisRanges = true
			setStartup(t, false)
			if c.version != "" {
				bouncer.cacheClient.Set(rangesVersionKey, c.version, 60)
				bouncer.cacheClient.Set(rangesDataKey, c.data, 60)
			}
			addTestRange(t, "198.51.100.0/24")
			// Another instance holds the lease: this one keeps its ranges.
			bouncer.cacheClient.Set(cacheTimeoutKey, cache.NoBannedValue, 60)
			if err := handleStreamCache(bouncer); err != nil {
				t.Fatalf("follower: %v", err)
			}
			if !inRange("198.51.100.9") {
				t.Fatal("follower dropped its ranges")
			}
			bouncer.cacheClient.Delete(cacheTimeoutKey)
			if err := handleStreamCache(bouncer); err != nil {
				t.Fatalf("lease holder: %v", err)
			}
			if got, _ := q.Load().(string); !strings.Contains(got, "startup=true") {
				t.Fatalf("query = %q, want a full pull", got)
			}
			data, _ := bouncer.cacheClient.Get(rangesDataKey)
			version, _ := bouncer.cacheClient.Get(rangesVersionKey)
			shared := ip.NewRanges()
			if err := shared.Decode(data, version, time.Now()); err != nil {
				t.Fatalf("republished ranges: %v", err)
			}
			if _, ok := shared.Get("203.0.113.9", time.Now()); !ok {
				t.Fatal("republished ranges lack the pulled range")
			}
		})
	}
}

// TestPublishRangesLeavesNoVersionAfterAConcurrentPublish: when another instance published during
// this pull, neither copy has every change, so the next lease holder must pull everything.
func TestPublishRangesLeavesNoVersionAfterAConcurrentPublish(t *testing.T) {
	var q atomic.Value
	bouncer := newRangeStreamBouncer(t, true, oneRangeBody, &q)
	bouncer.redisRanges = true
	publishRanges(bouncer, "")
	started := rangesVersion
	bouncer.cacheClient.Set(rangesVersionKey, "published-by-another", 60)
	publishRanges(bouncer, started)
	if v, err := bouncer.cacheClient.Get(rangesVersionKey); err == nil {
		t.Fatalf("version = %q, want none", v)
	}
	if _, ok, err := loadSharedRanges(bouncer); ok || err != nil {
		t.Fatalf("loadSharedRanges = %v %v, want false: a full pull", ok, err)
	}
}

func TestHandleStreamTickerSkipsOverlappingUpdates(t *testing.T) {
	var q atomic.Value
	bouncer := newRangeStreamBouncer(t, true, oneRangeBody, &q)
	streamUpdate.Lock()
	handleStreamTicker(bouncer)
	streamUpdate.Unlock()
	if got, _ := q.Load().(string); got != "" {
		t.Fatalf("an overlapping tick pulled the stream: %q", got)
	}
}

// TestServeHTTPBlocksRangeDecision: a client inside a banned range is
// blocked even though its own IP has no decision; others pass.
func TestServeHTTPBlocksRangeDecision(t *testing.T) {
	log := logger.New("ERROR", "")
	cacheClient := &cache.Client{}
	cacheClient.New(log, false, "", nil, "", "")
	resetRanges(t)
	addTestRange(t, "203.0.113.0/24")

	checker, err := ip.NewChecker(log, []string{})
	if err != nil {
		t.Fatal(err)
	}
	var passed int
	bouncer := &Bouncer{
		next:                   http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { passed++ }),
		enabled:                true,
		crowdsecMode:           configuration.StreamMode,
		cacheClient:            cacheClient,
		log:                    log,
		streamRanges:           true,
		serverPoolStrategy:     &ip.PoolStrategy{Checker: checker},
		clientPoolStrategy:     &ip.PoolStrategy{Checker: checker},
		captchaClient:          &captcha.Client{},
		remediationStatusCode:  http.StatusForbidden,
		banTemplateContentType: "text/html",
	}

	for _, c := range []struct {
		remote string
		want   int
	}{
		{"203.0.113.77:4000", http.StatusForbidden},
		{"198.51.100.1:4000", http.StatusOK},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
		req.RemoteAddr = c.remote
		bouncer.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s: status %d, want %d", c.remote, rec.Code, c.want)
		}
	}
	if passed != 1 {
		t.Fatalf("next called %d times, want 1", passed)
	}
}

func TestValidateStreamRanges(t *testing.T) {
	log := logger.New("ERROR", "")
	cfg := configuration.New()
	cfg.CrowdsecLapiKey = "test"
	cfg.CrowdsecMode = configuration.StreamMode
	cfg.CrowdsecStreamRanges = true
	if err := configuration.ValidateParams(cfg, log); err != nil {
		t.Fatalf("stream + ranges: %v", err)
	}
	cfg.CrowdsecMode = configuration.LiveMode
	if err := configuration.ValidateParams(cfg, log); err == nil {
		t.Fatal("want an error: ranges outside stream mode")
	}
	cfg.CrowdsecMode = configuration.StreamMode
	cfg.RedisCacheEnabled = true
	cfg.RedisCacheHost = "redis:6379"
	if err := configuration.ValidateParams(cfg, log); err != nil {
		t.Fatalf("ranges with the redis cache: %v", err)
	}
}
