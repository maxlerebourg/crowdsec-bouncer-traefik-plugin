package crowdsec_bouncer_traefik_plugin //nolint:revive,stylecheck

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"text/template"
	"time"

	cache "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pkg/cache"
	captcha "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pkg/captcha"
	configuration "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	ip "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pkg/ip"
	logger "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

func TestServeHTTP(t *testing.T) {
	cfg := CreateConfig()
	cfg.CrowdsecLapiKey = "test"

	ctx := context.Background()
	next := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {})

	handler, err := New(ctx, next, cfg, "demo-plugin")
	if err != nil {
		t.Fatal(err)
	}

	recorder := httptest.NewRecorder()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost", nil)
	if err != nil {
		t.Fatal(err)
	}

	handler.ServeHTTP(recorder, req)
}

func TestNew(t *testing.T) {
	type args struct {
		ctx    context.Context //nolint:containedctx
		next   http.Handler
		config *configuration.Config
		name   string
	}
	tests := []struct {
		name    string
		args    args
		want    http.Handler
		wantErr bool
	}{
		// TODO: Add test cases.
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := New(tt.args.ctx, tt.args.next, tt.args.config, tt.args.name)
			if (err != nil) != tt.wantErr {
				t.Errorf("New() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("New() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestBouncer_ServeHTTP(t *testing.T) {
	type fields struct {
		next                   http.Handler
		name                   string
		template               *template.Template
		enabled                bool
		crowdsecScheme         string
		crowdsecHost           string
		crowdsecKey            string
		crowdsecMode           string
		updateInterval         int64
		defaultDecisionTimeout int64
		forwardedCustomHeader  string
		clientPoolStrategy     *ip.PoolStrategy
		serverPoolStrategy     *ip.PoolStrategy
		httpClient             *http.Client
		cacheClient            *cache.Client
	}
	type args struct {
		rw  http.ResponseWriter
		req *http.Request
	}
	tests := []struct {
		name   string
		fields fields
		args   args
	}{
		// TODO: Add test cases.
	}
	for _, tt := range tests {
		t.Run(tt.name, func(_ *testing.T) {
			bouncer := &Bouncer{
				next:                   tt.fields.next,
				name:                   tt.fields.name,
				template:               tt.fields.template,
				enabled:                tt.fields.enabled,
				crowdsecScheme:         tt.fields.crowdsecScheme,
				crowdsecHost:           tt.fields.crowdsecHost,
				crowdsecKey:            tt.fields.crowdsecKey,
				crowdsecMode:           tt.fields.crowdsecMode,
				updateInterval:         tt.fields.updateInterval,
				defaultDecisionTimeout: tt.fields.defaultDecisionTimeout,
				forwardedCustomHeader:  tt.fields.forwardedCustomHeader,
				clientPoolStrategy:     tt.fields.clientPoolStrategy,
				serverPoolStrategy:     tt.fields.serverPoolStrategy,
				httpClient:             tt.fields.httpClient,
				cacheClient:            tt.fields.cacheClient,
			}
			bouncer.ServeHTTP(tt.args.rw, tt.args.req)
		})
	}
}

func Test_handleNoStreamCache(t *testing.T) {
	newBouncer := func(mode string, updateMaxFailure int64) *Bouncer {
		log := logger.New("ERROR", "")
		cacheClient := &cache.Client{}
		cacheClient.New(log, false, "", nil, "", "")
		return &Bouncer{
			crowdsecScheme:         "http",
			crowdsecHost:           "127.0.0.1:1",
			crowdsecPath:           "/",
			crowdsecMode:           mode,
			updateMaxFailure:       updateMaxFailure,
			defaultDecisionTimeout: 60,
			httpClient:             &http.Client{Timeout: time.Second},
			cacheClient:            cacheClient,
			log:                    log,
		}
	}

	tests := []struct {
		name             string
		mode             string
		updateMaxFailure int64
		want             string
		wantErr          bool
	}{
		{
			name:             "live mode blocks by default when crowdsec is unreachable",
			mode:             configuration.LiveMode,
			updateMaxFailure: 0,
			want:             cache.BannedValue,
			wantErr:          true,
		},
		{
			name:             "live mode blocks for any positive updateMaxFailure",
			mode:             configuration.LiveMode,
			updateMaxFailure: 3,
			want:             cache.BannedValue,
			wantErr:          true,
		},
		{
			name:             "live mode lets the request through when updateMaxFailure is -1",
			mode:             configuration.LiveMode,
			updateMaxFailure: -1,
			want:             cache.NoBannedValue,
			wantErr:          true,
		},
		{
			name:             "none mode lets the request through when updateMaxFailure is -1",
			mode:             configuration.NoneMode,
			updateMaxFailure: -1,
			want:             cache.NoBannedValue,
			wantErr:          true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := handleNoStreamCache(newBouncer(tt.mode, tt.updateMaxFailure), "1.2.3.4")
			if (err != nil) != tt.wantErr {
				t.Errorf("handleNoStreamCache() error = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("handleNoStreamCache() = %q, want %q", got, tt.want)
			}
		})
	}
}

func Test_handleStreamCache(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{
			"deleted": [{"type": "captcha", "scope": "Ip", "value": "192.0.2.10", "duration": "-1s"}],
			"new": [{"type": "ban", "scope": "Ip", "value": "192.0.2.10", "duration": "1h"}]
		}`))
	}))
	defer server.Close()
	serverURL, _ := url.Parse(server.URL)
	log := logger.New("ERROR", "")
	cacheClient := &cache.Client{}
	cacheClient.New(log, false, "", nil, "", "")
	bouncer := &Bouncer{
		crowdsecScheme:      serverURL.Scheme,
		crowdsecHost:        serverURL.Host,
		crowdsecHeader:      "X-Api-Key",
		crowdsecStreamRoute: "/v1/decisions/stream",
		updateInterval:      60,
		httpClient:          server.Client(),
		captchaClient:       &captcha.Client{},
		cacheClient:         cacheClient,
		log:                 log,
	}

	if err := handleStreamCache(bouncer); err != nil {
		t.Fatalf("handleStreamCache() error = %v", err)
	}
	if got, err := cacheClient.Get("192.0.2.10"); err != nil || got != cache.BannedValue {
		t.Errorf("expected the replacing ban to be cached, got %q, %v", got, err)
	}
}

func Test_remediationFallback(t *testing.T) {
	throttle := `{"type": "throttle", "scope": "Ip", "value": "192.0.2.20", "duration": "1h"}`
	captchaDecision := `{"type": "captcha", "scope": "Ip", "value": "192.0.2.20", "duration": "1h"}`
	log := logger.New("ERROR", "")
	validCaptcha := &captcha.Client{}
	if err := validCaptcha.New(log, nil, &http.Client{}, configuration.HcaptchaProvider, "", "", "", "", "site", "secret", "", "captcha.html", 60); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name      string
		fallback  string
		noCaptcha bool
		decisions string
		want      string
	}{
		{"an unknown type is a ban by default", "", false, "[" + throttle + "]", cache.BannedValue},
		{"an unknown type follows the captcha fallback", configuration.ActionCaptcha, false, "[" + throttle + "]", cache.CaptchaValue},
		{"an unknown type is ignored", configuration.ActionIgnore, false, "[" + throttle + "]", cache.NoBannedValue},
		{"a ban wins over an unknown type turned into a captcha", configuration.ActionCaptcha, false, "[" + throttle + `, {"type": "ban", "duration": "1h"}]`, cache.BannedValue},
		{"an ignored type leaves the captcha", configuration.ActionIgnore, false, `[{"type": "captcha", "duration": "1h"}, ` + throttle + "]", cache.CaptchaValue},
		{"a captcha without provider is a ban by default", "", true, "[" + captchaDecision + "]", cache.BannedValue},
		{"a captcha without provider is ignored", configuration.ActionIgnore, true, "[" + captchaDecision + "]", cache.NoBannedValue},
		{"the captcha fallback without provider is a ban", configuration.ActionCaptcha, true, "[" + throttle + "]", cache.BannedValue},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tt.decisions))
			}))
			defer server.Close()
			serverURL, _ := url.Parse(server.URL)
			bouncer := &Bouncer{
				crowdsecScheme:      serverURL.Scheme,
				crowdsecHost:        serverURL.Host,
				crowdsecPath:        "/",
				crowdsecHeader:      "X-Api-Key",
				crowdsecMode:        configuration.NoneMode,
				remediationFallback: tt.fallback,
				httpClient:          server.Client(),
				log:                 logger.New("ERROR", ""),
			}
			bouncer.captchaClient = validCaptcha
			if tt.noCaptcha {
				bouncer.captchaClient = &captcha.Client{}
			}
			value, _ := handleNoStreamCache(bouncer, "192.0.2.20")
			if got := bouncer.remediation(value); got != tt.want {
				t.Errorf("remediation(%q) = %q, want %q", value, got, tt.want)
			}
		})
	}
}

type nextRecorder struct {
	called bool
}

func (n *nextRecorder) ServeHTTP(_ http.ResponseWriter, _ *http.Request) {
	n.called = true
}

func TestLiveCacheIsSharedByMiddlewaresWithDifferentSettings(t *testing.T) {
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"type": "captcha", "scope": "Ip", "value": "192.0.2.40", "duration": "1h"}]`))
	}))
	defer lapi.Close()
	lapiURL, _ := url.Parse(lapi.URL)
	cacheClient := &cache.Client{}
	cacheClient.New(logger.New("ERROR", ""), false, "", nil, "", "")
	t.Cleanup(func() { cacheClient.Delete("192.0.2.40") })

	newConfig := func() *configuration.Config {
		cfg := CreateConfig()
		cfg.Enabled = true
		cfg.CrowdsecMode = configuration.LiveMode
		cfg.CrowdsecLapiHost = lapiURL.Host
		cfg.CrowdsecLapiKey = "test"
		return cfg
	}
	apiConfig := newConfig()
	apiConfig.RemediationFallback = configuration.ActionIgnore
	webConfig := newConfig()
	webConfig.CaptchaProvider = configuration.HcaptchaProvider
	webConfig.CaptchaSiteKey = "test-site-key"
	webConfig.CaptchaSecretKey = "secret"
	webConfig.CaptchaFilePath = "captcha.html"
	apiNext, webNext := &nextRecorder{}, &nextRecorder{}
	api, err := New(context.Background(), apiNext, apiConfig, "shared-cache-api")
	if err != nil {
		t.Fatal(err)
	}
	web, err := New(context.Background(), webNext, webConfig, "shared-cache-web")
	if err != nil {
		t.Fatal(err)
	}

	for _, step := range []struct {
		name     string
		handler  http.Handler
		next     *nextRecorder
		wantNext bool
	}{
		{name: "api ignores the captcha decision", handler: api, next: apiNext, wantNext: true},
		{name: "web still shows the captcha", handler: web, next: webNext},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		req.RemoteAddr = "192.0.2.40:1234"
		recorder := httptest.NewRecorder()
		step.handler.ServeHTTP(recorder, req)
		if step.next.called != step.wantNext {
			t.Errorf("%s: next called = %v", step.name, step.next.called)
		}
		if !step.wantNext && !strings.Contains(recorder.Body.String(), "test-site-key") {
			t.Errorf("%s: expected the captcha page, got status %d", step.name, recorder.Code)
		}
	}
	if got, _ := cacheClient.Get("192.0.2.40"); got != cache.CaptchaValue {
		t.Errorf("cached value = %q, want %q", got, cache.CaptchaValue)
	}
}

func Test_handleStreamCacheKeepsTheStrongestDecision(t *testing.T) {
	decision := func(decisionType, duration string) string {
		return `{"type": "` + decisionType + `", "scope": "Ip", "value": "192.0.2.50", "duration": "` + duration + `"}`
	}
	tests := []struct {
		name    string
		cached  string
		deleted string
		new     string
		want    string
	}{
		{name: "a captcha deletion keeps the ban", cached: cache.BannedValue, deleted: decision("captcha", "-1s"), want: cache.BannedValue},
		{name: "an unknown type deletion keeps the ban", cached: cache.BannedValue, deleted: decision("throttle", "-1s"), want: cache.BannedValue},
		{name: "an unknown type deletion keeps the captcha", cached: cache.CaptchaValue, deleted: decision("throttle", "-1s"), want: cache.CaptchaValue},
		{name: "an allow deletion keeps the ban", cached: cache.BannedValue, deleted: decision("allow", "-1s"), want: cache.BannedValue},
		{name: "a captcha deletion clears the captcha", cached: cache.CaptchaValue, deleted: decision("captcha", "-1s")},
		{name: "an unknown type deletion clears it", cached: cache.UnknownValue, deleted: decision("throttle", "-1s")},
		{name: "a ban deletion clears the ban", cached: cache.BannedValue, deleted: decision("ban", "-1s")},
		{name: "a captcha does not replace a ban", cached: cache.BannedValue, new: decision("captcha", "4h"), want: cache.BannedValue},
		{name: "an unknown type does not replace a ban", cached: cache.BannedValue, new: decision("throttle", "4h"), want: cache.BannedValue},
		{name: "an unknown type does not replace a captcha", cached: cache.CaptchaValue, new: decision("throttle", "4h"), want: cache.CaptchaValue},
		{name: "a ban replaces a captcha", cached: cache.CaptchaValue, new: decision("ban", "4h"), want: cache.BannedValue},
		{name: "a captcha replaces an unknown type", cached: cache.UnknownValue, new: decision("captcha", "4h"), want: cache.CaptchaValue},
		{name: "an unknown type is cached as such", new: decision("throttle", "4h"), want: cache.UnknownValue},
		{name: "an allow decision is not cached", new: decision("allow", "4h")},
		{name: "an expired decision is not cached", new: decision("ban", "-49s")},
		{name: "a decision shorter than a second is not cached", new: decision("captcha", "500ms")},
		{name: "a ban wins over a captcha in the same update", new: decision("ban", "4h") + "," + decision("captcha", "4h"), want: cache.BannedValue},
		{name: "a ban wins over a later captcha in the same update", new: decision("captcha", "4h") + "," + decision("ban", "4h"), want: cache.BannedValue},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"deleted": [` + tt.deleted + `], "new": [` + tt.new + `]}`))
			}))
			defer server.Close()
			serverURL, _ := url.Parse(server.URL)
			log := logger.New("ERROR", "")
			cacheClient := &cache.Client{}
			cacheClient.New(log, false, "", nil, "", "")
			cacheClient.Delete(cacheTimeoutKey)
			cacheClient.Delete("192.0.2.50")
			t.Cleanup(func() {
				cacheClient.Delete(cacheTimeoutKey)
				cacheClient.Delete("192.0.2.50")
			})
			if tt.cached != "" {
				cacheClient.Set("192.0.2.50", tt.cached, 3600)
			}
			bouncer := &Bouncer{
				crowdsecScheme:      serverURL.Scheme,
				crowdsecHost:        serverURL.Host,
				crowdsecHeader:      "X-Api-Key",
				crowdsecStreamRoute: "/v1/decisions/stream",
				updateInterval:      60,
				httpClient:          server.Client(),
				captchaClient:       &captcha.Client{},
				cacheClient:         cacheClient,
				log:                 log,
			}
			if err := handleStreamCache(bouncer); err != nil {
				t.Fatalf("handleStreamCache() error = %v", err)
			}
			if got, _ := cacheClient.Get("192.0.2.50"); got != tt.want {
				t.Errorf("cached value = %q, want %q", got, tt.want)
			}
		})
	}
}

func Test_crowdsecQuery_returnsBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(rw, `{"new":[]}`)
	}))
	defer server.Close()

	bouncer := &Bouncer{
		crowdsecHeader: "X-Api-Key",
		crowdsecKey:    "test",
		crowdsecMode:   configuration.LiveMode,
		httpClient:     server.Client(),
		log:            logger.New("ERROR", ""),
	}

	body, err := crowdsecQuery(bouncer, server.URL, nil)
	if err != nil {
		t.Fatalf("crowdsecQuery() unexpected error: %v", err)
	}
	if got, want := string(body), `{"new":[]}`; got != want {
		t.Fatalf("crowdsecQuery() body = %q, want %q", got, want)
	}
}

func Test_crowdsecQuery_reverseProxyStatuses(t *testing.T) {
	for _, status := range []int{http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				rw.WriteHeader(status)
				_, _ = io.WriteString(rw, "proxy error")
			}))
			defer server.Close()

			bouncer := &Bouncer{
				crowdsecHeader: "X-Api-Key",
				crowdsecKey:    "test",
				crowdsecMode:   configuration.LiveMode,
				httpClient:     server.Client(),
				log:            logger.New("ERROR", ""),
			}

			_, err := crowdsecQuery(bouncer, server.URL, nil)
			if err == nil {
				t.Fatalf("crowdsecQuery() expected an error for status %d", status)
			}
			if want := fmt.Sprintf("statusCode:%d", status); !strings.Contains(err.Error(), want) {
				t.Errorf("crowdsecQuery() error = %q, want it to contain %q", err, want)
			}
			if strings.Contains(err.Error(), "%!") {
				t.Errorf("crowdsecQuery() error = %q wraps a nil error", err)
			}
		})
	}
}

func Test_crowdsecQuery_reusesConnection(t *testing.T) {
	for _, status := range []int{
		http.StatusOK,
		http.StatusForbidden,
		http.StatusUnauthorized,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout,
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var mu sync.Mutex
			conns := map[string]bool{}
			server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				mu.Lock()
				conns[r.RemoteAddr] = true
				mu.Unlock()
				rw.WriteHeader(status)
				_, _ = io.WriteString(rw, strings.Repeat("x", 1024))
			}))
			defer server.Close()

			bouncer := &Bouncer{
				crowdsecHeader: "X-Api-Key",
				crowdsecKey:    "test",
				crowdsecMode:   configuration.LiveMode,
				httpClient:     server.Client(),
				log:            logger.New("ERROR", ""),
			}

			const calls = 10
			for i := 0; i < calls; i++ { //nolint:intrange
				_, _ = crowdsecQuery(bouncer, server.URL, nil)
			}

			mu.Lock()
			defer mu.Unlock()
			if len(conns) != 1 {
				t.Errorf("crowdsecQuery() opened %d connections for %d calls, want 1 (response body not drained?)", len(conns), calls)
			}
		})
	}
}

func TestHandleBanServeHTTPWithDifferentMethods(t *testing.T) {
	html := "<html>You are banned</html>"
	banTemplate, _ := template.New("html").Delims("{{", "}}").Parse(html)
	tests := []struct {
		name              string
		method            string
		banTemplate       *template.Template
		expectBodyContent bool
	}{
		{
			name:              "GET request should have body with template",
			method:            http.MethodGet,
			banTemplate:       banTemplate,
			expectBodyContent: true,
		},
		{
			name:              "HEAD request should NOT have body even with template",
			method:            http.MethodHead,
			banTemplate:       banTemplate,
			expectBodyContent: false,
		},
		{
			name:              "POST request should have body with template",
			method:            http.MethodPost,
			banTemplate:       banTemplate,
			expectBodyContent: true,
		},
		{
			name:              "PUT request should have body with template",
			method:            http.MethodPut,
			banTemplate:       banTemplate,
			expectBodyContent: true,
		},
		{
			name:              "DELETE request should have body with template",
			method:            http.MethodDelete,
			banTemplate:       banTemplate,
			expectBodyContent: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bouncer := &Bouncer{
				remediationStatusCode:   http.StatusForbidden,
				remediationCustomHeader: "X-Test-Remediation",
				banTemplate:             tt.banTemplate,
				banTemplateContentType:  "text/html; charset=utf-8",
			}

			rw := httptest.NewRecorder()
			req := &http.Request{Method: tt.method}
			bouncer.handleBanServeHTTP(rw, req, "0.0.0.0", "TEST")

			// Check status code
			if rw.Code != http.StatusForbidden {
				t.Errorf("Expected status code 403, got %d", rw.Code)
			}

			// Check custom header
			headerValue := rw.Header().Get("X-Test-Remediation")
			if headerValue != "ban" {
				t.Errorf("Expected header X-Test-Remediation to be 'ban', got %s", headerValue)
			}

			// Check body content
			body := rw.Body.String()
			hasBodyContent := len(body) > 0

			if hasBodyContent != tt.expectBodyContent {
				t.Errorf("Method %s: expected body content: %v, got body content: %v (body: %q)",
					tt.method, tt.expectBodyContent, hasBodyContent, body)
			}

			// If we expect body content, verify it matches template
			if tt.expectBodyContent && body != html {
				t.Errorf("Expected body %q, got %q", html, body)
			}
		})
	}
}

func TestHandleBanServeHTTPContentType(t *testing.T) {
	html := "<html>You are banned</html>"
	banTemplate, _ := template.New("html").Delims("{{", "}}").Parse(html)
	tests := []struct {
		name                   string
		banTemplate            *template.Template
		banTemplateContentType string
	}{
		{
			name:                   "Default HTML content type",
			banTemplate:            banTemplate,
			banTemplateContentType: "text/html; charset=utf-8",
		},
		{
			name:                   "Custom JSON content type",
			banTemplate:            banTemplate,
			banTemplateContentType: "application/json",
		},
		{
			name:                   "Content type set even when banTemplate is nil",
			banTemplate:            nil,
			banTemplateContentType: "application/json",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bouncer := &Bouncer{
				remediationStatusCode:  http.StatusForbidden,
				banTemplate:            tt.banTemplate,
				banTemplateContentType: tt.banTemplateContentType,
			}

			rw := httptest.NewRecorder()
			req := &http.Request{Method: http.MethodGet}
			bouncer.handleBanServeHTTP(rw, req, "0.0.0.0", "TEST")

			if got := rw.Header().Get("Content-Type"); got != tt.banTemplateContentType {
				t.Errorf("Expected Content-Type %q, got %q", tt.banTemplateContentType, got)
			}
		})
	}
}

func TestCaptchaMethodBasedLogic(t *testing.T) {
	tests := []struct {
		name              string
		method            string
		remediation       string
		expectBanFallback bool
	}{
		{
			name:              "GET with captcha remediation should allow captcha",
			method:            http.MethodGet,
			remediation:       cache.CaptchaValue,
			expectBanFallback: false,
		},
		{
			name:              "HEAD with captcha remediation should fallback to ban",
			method:            http.MethodHead,
			remediation:       cache.CaptchaValue,
			expectBanFallback: true,
		},
		{
			name:              "POST with captcha remediation should allow captcha",
			method:            http.MethodPost,
			remediation:       cache.CaptchaValue,
			expectBanFallback: false,
		},
		{
			name:              "PUT with captcha remediation should allow captcha",
			method:            http.MethodPut,
			remediation:       cache.CaptchaValue,
			expectBanFallback: false,
		},
		{
			name:              "DELETE with captcha remediation should allow captcha",
			method:            http.MethodDelete,
			remediation:       cache.CaptchaValue,
			expectBanFallback: false,
		},
		{
			name:              "PATCH with captcha remediation should allow captcha",
			method:            http.MethodPatch,
			remediation:       cache.CaptchaValue,
			expectBanFallback: false,
		},
		{
			name:              "OPTIONS with captcha remediation should allow captcha",
			method:            http.MethodOptions,
			remediation:       cache.CaptchaValue,
			expectBanFallback: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Test the core logic: captcha is served for all methods except HEAD
			shouldUseCaptcha := tt.remediation == cache.CaptchaValue && tt.method != http.MethodHead

			if shouldUseCaptcha == tt.expectBanFallback {
				t.Errorf("Method %s with %s remediation: expected ban fallback %v, but logic would use captcha %v",
					tt.method, tt.remediation, tt.expectBanFallback, shouldUseCaptcha)
			}
		})
	}
}

// blockingBody simulates a request body that never reaches EOF, like a
// bidirectional gRPC stream that keeps its body open for the whole life of
// the connection. Reading from it blocks until the test is done.
type blockingBody struct {
	done <-chan struct{}
}

func (b blockingBody) Read(_ []byte) (int, error) {
	<-b.done
	return 0, io.EOF
}

func (blockingBody) Close() error { return nil }

func Test_isBodyUnreadable(t *testing.T) {
	realBody := func() io.ReadCloser { return io.NopCloser(strings.NewReader("data")) }
	tests := []struct {
		name          string
		method        string
		protoMajor    int
		contentLength int64
		contentTypes  []string
		body          io.ReadCloser
		want          bool
	}{
		{name: "http2 grpc stream without content-length", method: http.MethodPost, protoMajor: 2, contentLength: -1, contentTypes: []string{"application/grpc"}, body: realBody(), want: true},
		{name: "http2 grpc+proto stream without content-length", method: http.MethodPost, protoMajor: 2, contentLength: -1, contentTypes: []string{" Application/GRPC+Proto ; charset=utf-8"}, body: realBody(), want: true},
		{name: "http2 connect stream without content-length", method: http.MethodPost, protoMajor: 2, contentLength: -1, contentTypes: []string{"application/connect+proto"}, body: realBody(), want: true},
		{name: "http3 grpc stream without content-length", method: http.MethodPost, protoMajor: 3, contentLength: -1, contentTypes: []string{"application/grpc"}, body: realBody(), want: true},
		{name: "http3 GET without content-length", method: http.MethodGet, protoMajor: 3, contentLength: -1, body: realBody(), want: true},
		{name: "http3 DELETE without content-length", method: http.MethodDelete, protoMajor: 3, contentLength: -1, body: realBody(), want: true},
		{name: "http2 grpc-web without content-length is readable", method: http.MethodPost, protoMajor: 2, contentLength: -1, contentTypes: []string{"application/grpc-web+proto"}, body: realBody(), want: false},
		{name: "http2 duplicate content-type headers are readable", method: http.MethodPost, protoMajor: 2, contentLength: -1, contentTypes: []string{"application/grpc", "application/json"}, body: realBody(), want: false},
		{name: "http2 POST without content-length and non-streaming content-type", method: http.MethodPost, protoMajor: 2, contentLength: -1, contentTypes: []string{"binary/octet-stream"}, body: realBody(), want: false},
		{name: "http2 PUT without content-length and empty content-type", method: http.MethodPut, protoMajor: 2, contentLength: -1, body: realBody(), want: false},
		{name: "http3 PATCH without content-length and non-streaming content-type", method: http.MethodPatch, protoMajor: 3, contentLength: -1, contentTypes: []string{"application/json"}, body: realBody(), want: false},
		{name: "http2 with content-length", method: http.MethodPost, protoMajor: 2, contentLength: 42, contentTypes: []string{"application/grpc"}, body: realBody(), want: false},
		{name: "http1.1 chunked without content-length", method: http.MethodPost, protoMajor: 1, contentLength: -1, contentTypes: []string{"application/grpc"}, body: realBody(), want: false},
		{name: "http2 without body", method: http.MethodPost, protoMajor: 2, contentLength: -1, contentTypes: []string{"application/grpc"}, body: nil, want: false},
		{name: "http2 with http.NoBody", method: http.MethodPost, protoMajor: 2, contentLength: -1, contentTypes: []string{"application/grpc"}, body: http.NoBody, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, _ := http.NewRequest(tt.method, "http://localhost", nil)
			req.ProtoMajor = tt.protoMajor
			req.ContentLength = tt.contentLength
			for _, ct := range tt.contentTypes {
				req.Header.Add("Content-Type", ct)
			}
			req.Body = tt.body
			if got := isBodyUnreadable(req); got != tt.want {
				t.Errorf("isBodyUnreadable() = %v, want %v", got, tt.want)
			}
		})
	}
}

func newUnreadableRequest(method string, done <-chan struct{}) *http.Request {
	req, _ := http.NewRequest(method, "http://localhost/api/admin/reservations/8fff14a2", blockingBody{done: done})
	req.ProtoMajor = 3
	req.ContentLength = -1
	return req
}

// newStreamingRequest builds an HTTP/2 request whose body never reaches EOF,
// like a bidirectional gRPC stream (issue #323).
func newStreamingRequest(done <-chan struct{}) *http.Request {
	req, _ := http.NewRequest(http.MethodPost, "http://localhost/signalexchange.SignalExchange/ConnectStream", blockingBody{done: done})
	req.Header.Set("Content-Type", "application/grpc")
	req.ProtoMajor = 2
	req.ContentLength = -1
	return req
}

// Test_appsecQuery_streamingDoesNotBlock is a regression test for issue #323:
// a gRPC streaming request whose body never reaches EOF must not be buffered
// (io.ReadAll would block until timeout and wrongly produce a 403). The appsec
// query must complete promptly, inspecting headers only.
func Test_appsecQuery_streamingDoesNotBlock(t *testing.T) {
	appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))
	defer appsecServer.Close()

	appsecURL, _ := url.Parse(appsecServer.URL)
	bouncer := &Bouncer{
		appsecScheme:           appsecURL.Scheme,
		appsecHost:             appsecURL.Host,
		appsecPath:             "/",
		appsecBodyLimit:        10485760,
		appsecUnreachableBlock: true,
		appsecFailureBlock:     true,
		httpAppsecClient:       appsecServer.Client(),
		log:                    logger.New("INFO", ""),
	}

	done := make(chan struct{})
	defer close(done)

	finished := make(chan error, 1)
	go func() {
		_, err := appsecQuery(bouncer, "1.2.3.4", newStreamingRequest(done))
		finished <- err
	}()

	select {
	case err := <-finished:
		if err != nil {
			t.Errorf("appsecQuery() on streaming request returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("appsecQuery() blocked on a streaming request body (issue #323 regression)")
	}
}

// Test_appsecQuery_dropUnreadableBody verifies that, when configured to do so,
// a request with an unreadable body is dropped (blocked) instead of forwarded
// without its body.
func Test_appsecQuery_dropUnreadableBody(t *testing.T) {
	appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))
	defer appsecServer.Close()

	appsecURL, _ := url.Parse(appsecServer.URL)
	bouncer := &Bouncer{
		appsecScheme:              appsecURL.Scheme,
		appsecHost:                appsecURL.Host,
		appsecPath:                "/",
		appsecBodyLimit:           10485760,
		appsecUnreadableBodyBlock: true,
		httpAppsecClient:          appsecServer.Client(),
		log:                       logger.New("INFO", ""),
	}

	type bodyReq func(done <-chan struct{}) *http.Request
	tests := []struct {
		name    string
		req     bodyReq
		wantErr bool
	}{
		// a streaming body that never reaches EOF is unreadable: the request is dropped.
		{name: "streaming request is dropped", req: newStreamingRequest, wantErr: true},
		// issue #351 regression: an HTTP/3 GET without content-length has no body to read, so it must not be dropped.
		{name: "bodyless HTTP/3 GET is not dropped", req: func(done <-chan struct{}) *http.Request { return newUnreadableRequest(http.MethodGet, done) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan struct{})
			defer close(done)

			finished := make(chan error, 1)
			go func() {
				_, err := appsecQuery(bouncer, "1.2.3.4", tc.req(done))
				finished <- err
			}()

			select {
			case err := <-finished:
				if tc.wantErr && err == nil {
					t.Error("appsecQuery() expected the request to be dropped, got nil")
				}
				if !tc.wantErr && err != nil {
					t.Errorf("appsecQuery() returned error: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("appsecQuery() blocked while handling the request body")
			}
		})
	}
}

func Test_appsecQuery_oversizedResponse(t *testing.T) {
	testCases := []struct {
		name       string
		statusCode int
		wantErr    bool
	}{
		{name: "OK passes", statusCode: http.StatusOK, wantErr: false},
		{name: "Forbidden blocks", statusCode: http.StatusForbidden, wantErr: true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				rw.WriteHeader(tc.statusCode)
				_, _ = io.WriteString(rw, strings.Repeat("x", int(appsecResponseBodyLimit)+1))
			}))
			defer appsecServer.Close()

			appsecURL, _ := url.Parse(appsecServer.URL)
			bouncer := &Bouncer{
				appsecScheme:     appsecURL.Scheme,
				appsecHost:       appsecURL.Host,
				appsecPath:       "/",
				appsecBodyLimit:  1000,
				httpAppsecClient: appsecServer.Client(),
				log:              logger.New("INFO", ""),
			}

			decision, err := appsecQuery(bouncer, "1.2.3.4", httptest.NewRequest(http.MethodGet, "http://localhost/", nil))
			if tc.wantErr && err == nil {
				t.Fatal("appsecQuery() expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("appsecQuery() returned error: %v", err)
			}
			if decision != nil {
				t.Fatalf("appsecQuery() returned decision: %v", decision)
			}
		})
	}
}

func Test_appsecQuery_failureStatuses(t *testing.T) {
	statuses := []int{http.StatusUnauthorized, http.StatusNotFound, http.StatusInternalServerError, http.StatusNotImplemented}
	for _, status := range statuses {
		for _, failureBlock := range []bool{true, false} {
			t.Run(fmt.Sprintf("%d failureBlock=%t", status, failureBlock), func(t *testing.T) {
				appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
					rw.WriteHeader(status)
				}))
				defer appsecServer.Close()

				appsecURL, _ := url.Parse(appsecServer.URL)
				bouncer := &Bouncer{
					appsecScheme:       appsecURL.Scheme,
					appsecHost:         appsecURL.Host,
					appsecPath:         "/",
					appsecFailureBlock: failureBlock,
					httpAppsecClient:   appsecServer.Client(),
					log:                logger.New("ERROR", ""),
				}

				decision, err := appsecQuery(bouncer, "1.2.3.4", httptest.NewRequest(http.MethodGet, "http://localhost/", nil))
				if failureBlock && err == nil {
					t.Fatal("appsecQuery() expected error, got nil")
				}
				if !failureBlock && err != nil {
					t.Fatalf("appsecQuery() returned error: %v", err)
				}
				if decision != nil {
					t.Fatalf("appsecQuery() returned decision: %v", decision)
				}
			})
		}
	}
}

func Test_appsecQuery_uriHeader(t *testing.T) {
	testCases := []struct {
		target string
		want   string
	}{
		{target: "/path?a=1", want: "/path?a=1"},
		{target: "https://example.com/path?a=1", want: "/path?a=1"},
		{target: "https://example.com", want: "/"},
		{target: "https://example.com/a%2Fb?q=%20", want: "/a%2Fb?q=%20"},
	}
	for _, tc := range testCases {
		t.Run(tc.target, func(t *testing.T) {
			var got string
			appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				got = r.Header.Get(crowdsecAppsecURIHeader)
				rw.WriteHeader(http.StatusOK)
			}))

			appsecURL, _ := url.Parse(appsecServer.URL)
			bouncer := &Bouncer{
				appsecScheme:     appsecURL.Scheme,
				appsecHost:       appsecURL.Host,
				appsecPath:       "/",
				httpAppsecClient: appsecServer.Client(),
				log:              logger.New("ERROR", ""),
			}

			_, err := appsecQuery(bouncer, "1.2.3.4", httptest.NewRequest(http.MethodGet, tc.target, nil))
			// Close waits for the handler, so reading got below does not race with it.
			appsecServer.Close()
			if err != nil {
				t.Fatalf("appsecQuery() returned error: %v", err)
			}
			if got != tc.want {
				t.Errorf("X-Crowdsec-Appsec-Uri = %q, want %q", got, tc.want)
			}
		})
	}
}

func Test_appsecQuery_reverseProxyStatuses(t *testing.T) {
	statuses := []int{http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout}
	for _, status := range statuses {
		for _, unreachableBlock := range []bool{true, false} {
			t.Run(fmt.Sprintf("%d unreachableBlock=%t", status, unreachableBlock), func(t *testing.T) {
				appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
					rw.WriteHeader(status)
				}))
				defer appsecServer.Close()

				appsecURL, _ := url.Parse(appsecServer.URL)
				bouncer := &Bouncer{
					appsecScheme: appsecURL.Scheme,
					appsecHost:   appsecURL.Host,
					appsecPath:   "/",
					// The opposite value proves that reverse proxy statuses ignore appsecFailureBlock.
					appsecUnreachableBlock: unreachableBlock,
					appsecFailureBlock:     !unreachableBlock,
					httpAppsecClient:       appsecServer.Client(),
					log:                    logger.New("ERROR", ""),
				}

				decision, err := appsecQuery(bouncer, "1.2.3.4", httptest.NewRequest(http.MethodGet, "http://localhost/", nil))
				if unreachableBlock && err == nil {
					t.Fatal("appsecQuery() expected error, got nil")
				}
				if !unreachableBlock && err != nil {
					t.Fatalf("appsecQuery() returned error: %v", err)
				}
				if decision != nil {
					t.Fatalf("appsecQuery() returned decision: %v", decision)
				}
			})
		}
	}
}

func TestHandleNextServeHTTPRelaysStructuredAppsecChallenge(t *testing.T) {
	appsecServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{
			"action":"challenge",
			"http_status":200,
			"user_body_content":"<html>challenge</html>",
			"user_cookies":["__crowdsec_challenge=value; Path=/; HttpOnly"],
			"user_headers":{
				"Content-Type":["text/html"],
				"Cache-Control":["no-store"]
			}
		}`))
	}))
	defer appsecServer.Close()

	appsecURL, err := url.Parse(appsecServer.URL)
	if err != nil {
		t.Fatal(err)
	}

	nextCalled := false
	bouncer := &Bouncer{
		next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			nextCalled = true
		}),
		appsecEnabled:           true,
		appsecScheme:            appsecURL.Scheme,
		appsecHost:              appsecURL.Host,
		appsecPath:              "/",
		httpAppsecClient:        appsecServer.Client(),
		remediationStatusCode:   http.StatusForbidden,
		remediationCustomHeader: "X-Remediation",
		log:                     logger.New("DEBUG", ""),
	}

	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil)
	bouncer.handleNextServeHTTP(recorder, req, "192.0.2.10")

	if nextCalled {
		t.Fatal("next handler should not be called for appsec challenge")
	}
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected challenge status 200, got %d", recorder.Code)
	}
	if got := recorder.Body.String(); got != "<html>challenge</html>" {
		t.Fatalf("expected appsec challenge body, got %q", got)
	}
	if got := recorder.Header().Get("Content-Type"); got != "text/html" {
		t.Fatalf("expected Content-Type relayed, got %q", got)
	}
	if got := recorder.Header().Get("Set-Cookie"); got != "__crowdsec_challenge=value; Path=/; HttpOnly" {
		t.Fatalf("expected Set-Cookie relayed, got %q", got)
	}
	if got := recorder.Header().Get("X-Remediation"); got != "challenge" {
		t.Fatalf("expected custom remediation header challenge, got %q", got)
	}
}

func serveAppsecEnvelope(t *testing.T, envelope string, recorder *httptest.ResponseRecorder) bool {
	t.Helper()
	return serveAppsecEnvelopeWithFallback(t, envelope, "", recorder)
}

func serveAppsecEnvelopeWithFallback(t *testing.T, envelope, fallback string, recorder *httptest.ResponseRecorder) bool {
	t.Helper()
	appsecServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(envelope))
	}))
	defer appsecServer.Close()

	appsecURL, err := url.Parse(appsecServer.URL)
	if err != nil {
		t.Fatal(err)
	}

	nextCalled := false
	bouncer := &Bouncer{
		next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			nextCalled = true
		}),
		appsecEnabled:           true,
		appsecScheme:            appsecURL.Scheme,
		appsecHost:              appsecURL.Host,
		appsecPath:              "/",
		httpAppsecClient:        appsecServer.Client(),
		remediationStatusCode:   http.StatusForbidden,
		remediationCustomHeader: "X-Remediation",
		remediationFallback:     fallback,
		captchaClient:           &captcha.Client{},
		log:                     logger.New("DEBUG", ""),
	}
	req := httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil)
	bouncer.handleNextServeHTTP(recorder, req, "192.0.2.10")
	return nextCalled
}

// AppSec RateLimit() sends {"action":"ban","http_status":429}; the client must see 429, not 403.
func TestHandleNextServeHTTPAppsecBanKeepsStatus(t *testing.T) {
	tests := []struct {
		name     string
		envelope string
		want     int
	}{
		{name: "rate limit", envelope: `{"action":"ban","http_status":429}`, want: http.StatusTooManyRequests},
		{name: "plain ban", envelope: `{"action":"ban","http_status":403}`, want: http.StatusForbidden},
		{name: "custom user code", envelope: `{"action":"ban","http_status":418}`, want: http.StatusTeapot},
		{name: "invalid user code", envelope: `{"action":"ban","http_status":99}`, want: http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			if serveAppsecEnvelope(t, tt.envelope, recorder) {
				t.Fatal("next handler should not be called for an appsec ban")
			}
			if recorder.Code != tt.want {
				t.Fatalf("expected status %d, got %d", tt.want, recorder.Code)
			}
			if got := recorder.Header().Get("X-Remediation"); got != "ban" {
				t.Fatalf("expected remediation header ban, got %q", got)
			}
		})
	}
}

func TestHandleNextServeHTTPAppsecChallengeWithoutBodyFallsBackToBan(t *testing.T) {
	tests := []struct {
		name     string
		envelope string
	}{
		{name: "missing body", envelope: `{"action":"challenge","http_status":200}`},
		{name: "empty body", envelope: `{"action":"challenge","http_status":200,"user_body_content":""}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			if serveAppsecEnvelope(t, tt.envelope, recorder) {
				t.Fatal("next handler should not be called for an appsec challenge without body")
			}
			if recorder.Code != http.StatusForbidden {
				t.Fatalf("expected fallback ban status 403, got %d", recorder.Code)
			}
			if got := recorder.Header().Get("X-Remediation"); got != "ban" {
				t.Fatalf("expected fallback remediation header ban, got %q", got)
			}
		})
	}
}

func TestHandleNextServeHTTPAppsecChallengeReplacesHeaders(t *testing.T) {
	recorder := httptest.NewRecorder()
	recorder.Header().Set("Content-Security-Policy", "default-src 'none'")
	recorder.Header().Set("Cache-Control", "public, max-age=3600")
	envelope := `{
		"action":"challenge",
		"http_status":200,
		"user_body_content":"<html>challenge</html>",
		"user_cookies":["first=1; Path=/","second=2; Path=/"],
		"user_headers":{
			"Content-Security-Policy":["script-src 'self' 'unsafe-inline'"],
			"Cache-Control":["no-store"]
		}
	}`
	if serveAppsecEnvelope(t, envelope, recorder) {
		t.Fatal("next handler should not be called for appsec challenge")
	}
	if got := recorder.Header().Values("Content-Security-Policy"); len(got) != 1 || got[0] != "script-src 'self' 'unsafe-inline'" {
		t.Fatalf("expected only the challenge Content-Security-Policy, got %q", got)
	}
	if got := recorder.Header().Values("Cache-Control"); len(got) != 1 || got[0] != "no-store" {
		t.Fatalf("expected only the challenge Cache-Control, got %q", got)
	}
	if got := recorder.Header().Values("Set-Cookie"); len(got) != 2 {
		t.Fatalf("expected two separate Set-Cookie headers, got %q", got)
	}
}

func TestHandleNextServeHTTPLegacyAppsecForbiddenFallsBackToBan(t *testing.T) {
	appsecServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer appsecServer.Close()

	appsecURL, err := url.Parse(appsecServer.URL)
	if err != nil {
		t.Fatal(err)
	}

	nextCalled := false
	bouncer := &Bouncer{
		next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			nextCalled = true
		}),
		appsecEnabled:           true,
		appsecScheme:            appsecURL.Scheme,
		appsecHost:              appsecURL.Host,
		appsecPath:              "/",
		httpAppsecClient:        appsecServer.Client(),
		remediationStatusCode:   http.StatusForbidden,
		remediationCustomHeader: "X-Remediation",
		log:                     logger.New("DEBUG", ""),
	}

	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil)
	bouncer.handleNextServeHTTP(recorder, req, "192.0.2.10")

	if nextCalled {
		t.Fatal("next handler should not be called for appsec forbidden")
	}
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("expected fallback ban status 403, got %d", recorder.Code)
	}
	if got := recorder.Header().Get("X-Remediation"); got != "ban" {
		t.Fatalf("expected fallback remediation header ban, got %q", got)
	}
}

// Test_appsecQuery_reusesConnection is a regression test for issue #384: the appsec response
// body must be drained for non-200 status response so net/http can return the conn to the idle pool.
func Test_appsecQuery_reusesConnection(t *testing.T) {
	for _, status := range []int{
		http.StatusOK,
		http.StatusForbidden,
		http.StatusUnauthorized,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout,
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var mu sync.Mutex
			conns := map[string]bool{}
			appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				mu.Lock()
				conns[r.RemoteAddr] = true
				mu.Unlock()
				rw.WriteHeader(status)
				if _, errWrite := rw.Write([]byte(`{"action":"allow"}`)); errWrite != nil {
					t.Errorf("appsec stub write: %v", errWrite)
				}
			}))
			defer appsecServer.Close()

			appsecURL, _ := url.Parse(appsecServer.URL)
			bouncer := &Bouncer{
				appsecScheme:       appsecURL.Scheme,
				appsecHost:         appsecURL.Host,
				appsecPath:         "/",
				appsecBodyLimit:    10485760,
				appsecFailureBlock: false,
				httpAppsecClient:   appsecServer.Client(),
				log:                logger.New("INFO", ""),
			}

			const calls = 10
			for i := 0; i < calls; i++ { //nolint:intrange
				req, _ := http.NewRequest(http.MethodGet, "http://localhost/", nil)
				_, _ = appsecQuery(bouncer, "1.2.3.4", req)
			}

			mu.Lock()
			defer mu.Unlock()
			if len(conns) != 1 {
				t.Errorf("appsecQuery() opened %d connections for %d calls, want 1 (response body not drained?)", len(conns), calls)
			}
		})
	}
}

func TestHandleNextServeHTTPStructuredBanKeepsBanTemplate(t *testing.T) {
	appsecServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"action":"ban","http_status":403,"user_body_content":"appsec default page"}`))
	}))
	defer appsecServer.Close()

	appsecURL, err := url.Parse(appsecServer.URL)
	if err != nil {
		t.Fatal(err)
	}

	banTemplate, err := template.New("ban").Parse("<html>BAN ip={{.ClientIP}} reason={{.RemediationReason}}</html>")
	if err != nil {
		t.Fatal(err)
	}

	nextCalled := false
	bouncer := &Bouncer{
		next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			nextCalled = true
		}),
		appsecEnabled:           true,
		appsecScheme:            appsecURL.Scheme,
		appsecHost:              appsecURL.Host,
		appsecPath:              "/",
		httpAppsecClient:        appsecServer.Client(),
		remediationStatusCode:   http.StatusForbidden,
		remediationCustomHeader: "X-Remediation",
		banTemplate:             banTemplate,
		banTemplateContentType:  "text/html; charset=utf-8",
		log:                     logger.New("ERROR", ""),
	}

	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/protected", nil)
	bouncer.handleNextServeHTTP(recorder, req, "192.0.2.10")

	if nextCalled {
		t.Fatal("next handler should not be called for an appsec ban")
	}
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", recorder.Code)
	}
	want := "<html>BAN ip=192.0.2.10 reason=APPSEC</html>"
	if got := recorder.Body.String(); got != want {
		t.Fatalf("appsec ban must keep the configured ban template, got %q want %q", got, want)
	}
	if got := recorder.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Fatalf("expected banTemplateContentType, got %q", got)
	}
	if got := recorder.Header().Get("X-Remediation"); got != "ban" {
		t.Fatalf("expected remediation header ban, got %q", got)
	}
}

func Test_appsecQuery_unreadableBodyMethods(t *testing.T) {
	appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))
	defer appsecServer.Close()

	appsecURL, _ := url.Parse(appsecServer.URL)

	tests := []struct {
		method      string
		wantDropped bool
	}{
		{method: http.MethodGet, wantDropped: false},
		{method: http.MethodHead, wantDropped: false},
		{method: http.MethodOptions, wantDropped: false},
		{method: http.MethodDelete, wantDropped: false},
		{method: http.MethodPost, wantDropped: true},
		{method: http.MethodPut, wantDropped: true},
		{method: http.MethodPatch, wantDropped: true},
	}

	for _, tt := range tests {
		t.Run(tt.method, func(t *testing.T) {
			bouncer := &Bouncer{
				appsecScheme:              appsecURL.Scheme,
				appsecHost:                appsecURL.Host,
				appsecPath:                "/",
				appsecBodyLimit:           10485760,
				appsecUnreadableBodyBlock: true,
				appsecUnreachableBlock:    true,
				appsecFailureBlock:        true,
				httpAppsecClient:          appsecServer.Client(),
				log:                       logger.New("INFO", ""),
			}

			done := make(chan struct{})
			defer close(done)

			req := newUnreadableRequest(tt.method, done)
			req.Header.Set("Content-Type", "application/grpc")

			finished := make(chan error, 1)
			go func() {
				_, err := appsecQuery(bouncer, "1.2.3.4", req)
				finished <- err
			}()

			select {
			case err := <-finished:
				if tt.wantDropped && err == nil {
					t.Errorf("appsecQuery() on an unreadable-body %s: expected the request to be dropped, got nil", tt.method)
				}
				if !tt.wantDropped && err != nil {
					t.Errorf("appsecQuery() on a bodyless HTTP/3 %s returned error: %v", tt.method, err)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("appsecQuery() blocked on an unreadable %s body", tt.method)
			}
		})
	}
}

// Test_appsecQuery_forwardsHTTPVersion verifies that the client HTTP version
// is forwarded to CrowdSec AppSec via X-Crowdsec-Appsec-Http-Version.
func Test_appsecQuery_forwardsHTTPVersion(t *testing.T) {
	tests := []struct {
		name        string
		protoMajor  int
		protoMinor  int
		expectedHdr string
	}{
		{
			name:        "HTTP/1.0",
			protoMajor:  1,
			protoMinor:  0,
			expectedHdr: "10",
		},
		{
			name:        "HTTP/1.1",
			protoMajor:  1,
			protoMinor:  1,
			expectedHdr: "11",
		},
		{
			name:        "HTTP/2.0",
			protoMajor:  2,
			protoMinor:  0,
			expectedHdr: "20",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var capturedVersion string
			appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				capturedVersion = r.Header.Get(crowdsecAppsecHTTPVersionHeader)
				rw.WriteHeader(http.StatusOK)
				if _, err := rw.Write([]byte(`{"action":"allow"}`)); err != nil {
					t.Errorf("write response: %v", err)
				}
			}))
			defer appsecServer.Close()

			appsecURL, _ := url.Parse(appsecServer.URL)
			bouncer := &Bouncer{
				appsecScheme:       appsecURL.Scheme,
				appsecHost:         appsecURL.Host,
				appsecPath:         "/",
				appsecBodyLimit:    10485760,
				appsecFailureBlock: false,
				httpAppsecClient:   appsecServer.Client(),
				log:                logger.New("INFO", ""),
			}

			req, _ := http.NewRequest(http.MethodGet, "http://localhost/", nil)
			req.ProtoMajor = tt.protoMajor
			req.ProtoMinor = tt.protoMinor

			_, err := appsecQuery(bouncer, "1.2.3.4", req)
			if err != nil {
				t.Fatalf("appsecQuery() unexpected error: %v", err)
			}

			if capturedVersion != tt.expectedHdr {
				t.Errorf("expected %s header %q, got %q", crowdsecAppsecHTTPVersionHeader, tt.expectedHdr, capturedVersion)
			}
		})
	}
}

func TestServeHTTPServesAppsecCaptchaInAppsecMode(t *testing.T) {
	appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusForbidden)
		_, _ = rw.Write([]byte(`{"action":"captcha","http_status":403}`))
	}))
	defer appsecServer.Close()

	appsecURL, err := url.Parse(appsecServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg := CreateConfig()
	cfg.Enabled = true
	cfg.CrowdsecMode = configuration.AppsecMode
	cfg.CrowdsecLapiKey = "test"
	cfg.CrowdsecAppsecEnabled = true
	cfg.CrowdsecAppsecHost = appsecURL.Host
	cfg.CaptchaProvider = configuration.HcaptchaProvider
	cfg.CaptchaSiteKey = "test-site-key"
	cfg.CaptchaSecretKey = "secret"
	cfg.CaptchaFilePath = "captcha.html"
	nextCalled := false
	handler, err := New(context.Background(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		nextCalled = true
	}), cfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	cacheClient := &cache.Client{}
	cacheClient.New(logger.New("INFO", ""), false, "", nil, "", "")
	t.Cleanup(func() { cacheClient.Delete("192.0.2.30_captcha") })

	for _, solved := range []bool{false, true} {
		nextCalled = false
		if solved {
			cacheClient.Set("192.0.2.30_captcha", cache.CaptchaDoneValue, 60)
		}
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		req.RemoteAddr = "192.0.2.30:1234"
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)

		if nextCalled != solved {
			t.Errorf("solved=%t: expected next handler called=%t", solved, solved)
		}
		if !solved && (recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "test-site-key")) {
			t.Errorf("expected the captcha page, got status %d", recorder.Code)
		}
	}
}

func TestHandleNextServeHTTPKeepsChallengePathsFromTheBackend(t *testing.T) {
	appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))
	defer appsecServer.Close()

	appsecURL, err := url.Parse(appsecServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	nextCalled := false
	bouncer := &Bouncer{
		next: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			nextCalled = true
		}),
		appsecEnabled:    true,
		appsecScheme:     appsecURL.Scheme,
		appsecHost:       appsecURL.Host,
		appsecPath:       "/",
		httpAppsecClient: appsecServer.Client(),
		log:              logger.New("INFO", ""),
	}

	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/crowdsec-internal/challenge/custom.js", nil)
	bouncer.handleNextServeHTTP(recorder, req, "192.0.2.10")

	if nextCalled || recorder.Code != http.StatusNotFound {
		t.Fatalf("expected a 404 without reaching the backend, got status %d (next called: %t)", recorder.Code, nextCalled)
	}
}

// A body that cannot be read (client aborted the upload) must not be turned into a ban (issue #395).
func TestHandleNextServeHTTPBodyReadErrorIsNotABan(t *testing.T) {
	tests := []struct {
		name       string
		clientGone bool
		wantStatus int
	}{
		{name: "client gone", clientGone: true, wantStatus: statusClientClosedRequest},
		{name: "client still connected", clientGone: false, wantStatus: http.StatusBadRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bouncer := &Bouncer{
				appsecEnabled:         true,
				appsecBodyLimit:       10485760,
				remediationStatusCode: http.StatusForbidden,
				log:                   logger.New("DEBUG", ""),
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.clientGone {
				cancel()
			}
			req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", iotest.ErrReader(io.ErrUnexpectedEOF)).WithContext(ctx)
			recorder := httptest.NewRecorder()
			blockedBefore := atomic.LoadInt64(&blockedRequests)

			bouncer.handleNextServeHTTP(recorder, req, "192.0.2.10")

			if recorder.Code != tc.wantStatus {
				t.Errorf("expected status %d, got %d", tc.wantStatus, recorder.Code)
			}
			if got := atomic.LoadInt64(&blockedRequests) - blockedBefore; got != 0 {
				t.Errorf("expected no blocked request to be counted, got %d", got)
			}
		})
	}
}

func TestAppsecTimeoutMillisecondsSkipsSlowAppsec(t *testing.T) {
	release := make(chan struct{})
	appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		select {
		case <-release:
		case <-time.After(3 * time.Second):
		}
		rw.WriteHeader(http.StatusOK)
	}))
	// Not a defer: Yaegi v0.16.3 deadlocks when a deferred call waits for a closure of the same function.
	t.Cleanup(appsecServer.Close)
	defer close(release)

	cfg := CreateConfig()
	cfg.Enabled = true
	cfg.CrowdsecMode = configuration.AppsecMode
	cfg.CrowdsecLapiKey = "test"
	cfg.CrowdsecAppsecEnabled = true
	cfg.CrowdsecAppsecScheme = configuration.HTTP
	cfg.CrowdsecAppsecHost = strings.TrimPrefix(appsecServer.URL, "http://")
	cfg.CrowdsecAppsecUnreachableBlock = false
	cfg.HTTPTimeoutSeconds = 10
	cfg.CrowdsecAppsecTimeoutMilliseconds = 100

	nextCalled := false
	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		rw.WriteHeader(http.StatusOK)
	})
	handler, err := New(context.Background(), next, cfg, "appsec-timeout")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.RemoteAddr = "192.0.2.10:1234"
	recorder := httptest.NewRecorder()
	start := time.Now()
	handler.ServeHTTP(recorder, req)
	elapsed := time.Since(start)

	if elapsed > time.Second {
		t.Errorf("expected the AppSec call to give up after ~100ms, request took %s", elapsed)
	}
	if !nextCalled || recorder.Code != http.StatusOK {
		t.Errorf("expected the request to reach the backend (fail open), got status %d nextCalled=%v", recorder.Code, nextCalled)
	}
}

// An AppSec hook can SetRemediation() to any string; unknown actions follow remediationFallback.
func TestHandleNextServeHTTPAppsecUnknownActionFollowsFallback(t *testing.T) {
	tests := []struct {
		name     string
		envelope string
		fallback string
		wantNext bool
		want     int
	}{
		{name: "unknown action is a ban by default", envelope: `{"action":"throttle","http_status":403}`, want: http.StatusForbidden},
		{name: "unknown action keeps the ban status", envelope: `{"action":"throttle","http_status":429}`, fallback: configuration.ActionBan, want: http.StatusTooManyRequests},
		{name: "unknown action is ignored", envelope: `{"action":"throttle","http_status":403}`, fallback: configuration.ActionIgnore, wantNext: true, want: http.StatusOK},
		{name: "captcha fallback without provider is a ban", envelope: `{"action":"throttle","http_status":403}`, fallback: configuration.ActionCaptcha, want: http.StatusForbidden},
		{name: "captcha without provider is a ban by default", envelope: `{"action":"captcha","http_status":403}`, want: http.StatusForbidden},
		{name: "captcha without provider is ignored", envelope: `{"action":"captcha","http_status":403}`, fallback: configuration.ActionIgnore, wantNext: true, want: http.StatusOK},
		{name: "ban is not ignored", envelope: `{"action":"ban","http_status":403}`, fallback: configuration.ActionIgnore, want: http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			if got := serveAppsecEnvelopeWithFallback(t, tt.envelope, tt.fallback, recorder); got != tt.wantNext {
				t.Fatalf("next called = %v, want %v", got, tt.wantNext)
			}
			if recorder.Code != tt.want {
				t.Fatalf("expected status %d, got %d", tt.want, recorder.Code)
			}
		})
	}
}

// The X-Crowdsec-Appsec-* headers are set by the bouncer only: a client cannot add one,
// such as the transaction id AppSec uses in its logs.
func Test_appsecQuery_dropsClientAppsecHeaders(t *testing.T) {
	var got http.Header
	appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		rw.WriteHeader(http.StatusOK)
	}))
	defer appsecServer.Close()
	appsecURL, _ := url.Parse(appsecServer.URL)
	bouncer := &Bouncer{
		appsecScheme:     appsecURL.Scheme,
		appsecHost:       appsecURL.Host,
		appsecPath:       "/",
		appsecKey:        "appsec-key",
		httpAppsecClient: appsecServer.Client(),
		log:              logger.New("ERROR", ""),
	}
	req := httptest.NewRequest(http.MethodGet, "http://example.com/page", nil)
	req.Header.Set("X-Crowdsec-Appsec-Transaction-Id", "client-chosen")
	req.Header.Set("X-Crowdsec-Appsec-Ip", "198.51.100.1")
	req.Header["x-crowdsec-appsec-custom"] = []string{"client-chosen"}
	req.Header.Set("X-Custom", "kept")
	if _, err := appsecQuery(bouncer, "192.0.2.80", req); err != nil {
		t.Fatal(err)
	}
	if got.Get("X-Crowdsec-Appsec-Transaction-Id") != "" || got.Get("X-Crowdsec-Appsec-Custom") != "" {
		t.Errorf("client AppSec headers forwarded: %v", got)
	}
	if got.Values("X-Crowdsec-Appsec-Ip")[0] != "192.0.2.80" || len(got.Values("X-Crowdsec-Appsec-Ip")) != 1 {
		t.Errorf("X-Crowdsec-Appsec-Ip = %q", got.Values("X-Crowdsec-Appsec-Ip"))
	}
	if got.Get("X-Crowdsec-Appsec-Api-Key") != "appsec-key" || got.Get("X-Custom") != "kept" {
		t.Errorf("headers = %v", got)
	}
}

func Test_handleStreamCacheKeysByCanonicalIP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"deleted": [], "new": [
			{"type": "ban", "scope": "Ip", "value": "2001:DB8::7", "duration": "1h"},
			{"type": "ban", "scope": "Ip", "value": "::ffff:192.0.2.60", "duration": "1h"},
			{"type": "ban", "scope": "Range", "value": "198.51.100.0/24", "duration": "1h"},
			{"type": "ban", "scope": "Ip", "value": "192.0.2.61\r\nFLUSHALL", "duration": "1h"},
			{"type": "ban", "scope": "Ip", "value": "192.0.2.62_captcha", "duration": "1h"}
		]}`))
	}))
	defer server.Close()
	serverURL, _ := url.Parse(server.URL)
	log := logger.New("ERROR", "")
	cacheClient := &cache.Client{}
	cacheClient.New(log, false, "", nil, "", "")
	keys := []string{"2001:db8::7", "2001:DB8::7", "192.0.2.60", "::ffff:192.0.2.60", "198.51.100.0/24", "192.0.2.61\r\nFLUSHALL", "192.0.2.62_captcha"}
	cacheClient.Delete(cacheTimeoutKey)
	t.Cleanup(func() {
		cacheClient.Delete(cacheTimeoutKey)
		for _, key := range keys {
			cacheClient.Delete(key)
		}
	})
	bouncer := &Bouncer{
		crowdsecScheme:      serverURL.Scheme,
		crowdsecHost:        serverURL.Host,
		crowdsecHeader:      "X-Api-Key",
		crowdsecStreamRoute: "/v1/decisions/stream",
		updateInterval:      60,
		httpClient:          server.Client(),
		captchaClient:       &captcha.Client{},
		cacheClient:         cacheClient,
		log:                 log,
	}
	if err := handleStreamCache(bouncer); err != nil {
		t.Fatalf("handleStreamCache() error = %v", err)
	}
	for i, key := range keys {
		_, err := cacheClient.Get(key)
		if cached := err == nil; cached != (i == 0 || i == 2) {
			t.Errorf("key %q cached = %v", key, cached)
		}
	}
}

// Issue #466: a backend that answers while it reads the body must get all of it, under and just over the limit.
func TestHandleNextServeHTTPForwardsTheWholeBodyToAnEchoingBackend(t *testing.T) {
	appsecServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		_, _ = io.Copy(io.Discard, req.Body)
		rw.WriteHeader(http.StatusOK)
	}))
	defer appsecServer.Close()
	echoServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		_, _ = io.Copy(rw, req.Body)
	}))
	defer echoServer.Close()

	appsecURL, _ := url.Parse(appsecServer.URL)
	echoURL, _ := url.Parse(echoServer.URL)
	const bodyLimit = 1 << 20
	bouncer := &Bouncer{
		next:             httputil.NewSingleHostReverseProxy(echoURL),
		appsecEnabled:    true,
		appsecScheme:     appsecURL.Scheme,
		appsecHost:       appsecURL.Host,
		appsecPath:       "/",
		appsecBodyLimit:  bodyLimit,
		httpAppsecClient: appsecServer.Client(),
		log:              logger.New("INFO", ""),
	}
	proxyServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		bouncer.handleNextServeHTTP(rw, req, "192.0.2.10")
	}))
	defer proxyServer.Close()

	for _, size := range []int{bodyLimit / 2, bodyLimit, bodyLimit + 100<<10, 3 * bodyLimit} {
		t.Run(fmt.Sprintf("%d bytes", size), func(t *testing.T) {
			body := make([]byte, size)
			for i := range body {
				body[i] = byte(i % 251)
			}
			for i := 0; i < 5; i++ { //nolint:intrange
				res, err := proxyServer.Client().Post(proxyServer.URL, "application/octet-stream", bytes.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				echoed, err := io.ReadAll(res.Body)
				_ = res.Body.Close()
				if err != nil || !bytes.Equal(echoed, body) {
					t.Fatalf("backend echoed %d of %d bytes (err: %v)", len(echoed), size, err)
				}
			}
		})
	}
}
