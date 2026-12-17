// Package crowdsec_bouncer_traefik_plugin implements a middleware that communicates with crowdsec.
// It can cache results in memory or using redis, or even ask crowdsec for every requests.
package crowdsec_bouncer_traefik_plugin //nolint:revive,stylecheck

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"text/template"
	"time"

	cache "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pkg/cache"
	captcha "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pkg/captcha"
	configuration "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pkg/configuration"
	ip "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pkg/ip"
	location "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pkg/location"
	logger "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pkg/logger"
)

const (
	crowdsecAppsecHeaderPrefix      = "X-Crowdsec-Appsec-"
	crowdsecAppsecIPHeader          = "X-Crowdsec-Appsec-Ip"
	crowdsecAppsecURIHeader         = "X-Crowdsec-Appsec-Uri"
	crowdsecAppsecHostHeader        = "X-Crowdsec-Appsec-Host"
	crowdsecAppsecVerbHeader        = "X-Crowdsec-Appsec-Verb"
	crowdsecAppsecHeader            = "X-Crowdsec-Appsec-Api-Key"
	crowdsecAppsecUserAgent         = "X-Crowdsec-Appsec-User-Agent"
	crowdsecAppsecHTTPVersionHeader = "X-Crowdsec-Appsec-Http-Version"
	crowdsecLapiHeader              = "X-Api-Key"
	crowdsecLapiRoute               = "v1/decisions"
	crowdsecLapiStreamRoute         = "v1/decisions/stream"
	crowdsecLapiMetricsRoute        = "v1/usage-metrics"
	crowdsecCapiHost                = "api.crowdsec.net"
	crowdsecCapiHeader              = "Authorization"
	crowdsecCapiLoginRoute          = "v2/watchers/login"
	crowdsecCapiStreamRoute         = "v2/decisions/stream"
	cacheTimeoutKey                 = "updated"
	appsecChallengePathPrefix       = "/crowdsec-internal/challenge/"
	appsecResponseBodyLimit         = 1 << 20 // 1 MiB
	statusClientClosedRequest       = 499
)

var errAppsecGetBody = errors.New("appsecQuery:GetBody")

// ##############################################################
// Important: traefik creates an instance of the bouncer per route.
// We rely on globals (both here and in the memory cache) to share info between
// routes. This means that some of the plugins parameters will only work "once"
// and will take the values of the first middleware that was instantiated even
// if you have different middlewares with different parameters. This design
// makes it impossible to have multiple crowdsec implementations per cluster (unless you have multiple traefik deployments in it)
// - updateInterval
// - updateMaxFailure
// - defaultDecisionTimeout
// - redisUnreachableBlock
// - appsecEnabled
// - appsecHost
// - metricsUpdateIntervalSeconds
// - others...
// ###################################

//nolint:gochecknoglobals
var (
	isCrowdsecStreamStartup = true
	isCrowdsecStreamHealthy = true
	// rangeDecisions holds the Range decisions when crowdsecStreamRanges is on: one stream feeds every middleware.
	rangeDecisions = ip.NewRanges()
	// rangesVersion is the version of the shared ranges this instance last loaded or published (with Redis).
	rangesVersion   string
	streamUpdate    sync.Mutex
	updateFailure   int64
	streamTicker    *time.Ticker
	metricsTicker   *time.Ticker
	lastMetricsPush time.Time
	blockedRequests int64
)

// CreateConfig creates the default plugin configuration.
func CreateConfig() *configuration.Config {
	return configuration.New()
}

// Bouncer a Bouncer struct.
type Bouncer struct {
	next     http.Handler
	name     string
	template *template.Template

	enabled                   bool
	streamRanges              bool
	redisRanges               bool
	appsecEnabled             bool
	appsecScheme              string
	appsecHost                string
	appsecPath                string
	appsecKey                 string
	appsecFailureBlock        bool
	appsecUnreachableBlock    bool
	appsecUnreadableBodyBlock bool
	appsecBodyLimit           int64
	appsecExcludedLocations   *location.Matcher
	crowdsecScheme            string
	crowdsecHost              string
	crowdsecPath              string
	crowdsecKey               string
	crowdsecMode              string
	crowdsecMachineID         string
	crowdsecPassword          string
	crowdsecScenarios         []string
	updateInterval            int64
	updateMaxFailure          int64
	defaultDecisionTimeout    int64
	remediationStatusCode     int
	remediationFallback       string
	remediationCustomHeader   string
	forwardedCustomHeader     string
	crowdsecStreamRoute       string
	crowdsecHeader            string
	redisUnreachableBlock     bool
	banTemplate               *template.Template
	banTemplateContentType    string
	traceCustomHeader         string
	clientPoolStrategy        *ip.PoolStrategy
	serverPoolStrategy        *ip.PoolStrategy
	httpClient                *http.Client
	httpAppsecClient          *http.Client
	cacheClient               *cache.Client
	captchaClient             *captcha.Client
	log                       *slog.Logger
}

// AppSecResponse is the structured remediation Appsec returns for a request.
type AppSecResponse struct {
	Action          string              `json:"action"`
	HTTPStatus      int                 `json:"http_status"`                 //nolint:tagliatelle
	UserBodyContent string              `json:"user_body_content,omitempty"` //nolint:tagliatelle
	UserCookies     []string            `json:"user_cookies,omitempty"`      //nolint:tagliatelle
	UserHeaders     map[string][]string `json:"user_headers,omitempty"`      //nolint:tagliatelle
}

// New creates the crowdsec bouncer plugin.
//
//nolint:nestif,gocyclo,gocognit,funlen,maintidx
func New(_ context.Context, next http.Handler, config *configuration.Config, name string) (http.Handler, error) {
	config.LogLevel = strings.ToUpper(config.LogLevel)
	log := logger.NewWithFormat(config.LogLevel, config.LogFilePath, config.LogFormat)

	if config.BanFilePath == "" && config.BanHTMLFilePath != "" {
		config.BanFilePath = config.BanHTMLFilePath
	}
	if config.CaptchaHTMLFilePath != "" {
		config.CaptchaFilePath = config.CaptchaHTMLFilePath
	}

	err := configuration.ValidateParams(config, log)
	if err != nil {
		log.Error("New:validateParams " + err.Error())
		return nil, err
	}

	serverChecker, _ := ip.NewChecker(log, config.ForwardedHeadersTrustedIPs)
	clientChecker, _ := ip.NewChecker(log, config.ClientTrustedIPs)
	appsecExcludedLocations, _ := location.NewMatcher(config.CrowdsecAppsecExcludedLocations)

	var tlsAppsecConfig *tls.Config
	if config.CrowdsecAppsecEnabled {
		tlsAppsecConfig, err = configuration.GetTLSConfigCrowdsec(config, log, true)
		if config.CrowdsecAppsecScheme == "" {
			config.CrowdsecAppsecScheme = config.CrowdsecLapiScheme
		}
		if err != nil {
			log.Error("New:getTLSConfigCrowdsec fail to get tlsAppsecConfig " + err.Error())
			return nil, err
		}
		apiAppsecKey, errAppsecKey := configuration.GetVariable(config, "CrowdsecAppsecKey")
		if errAppsecKey != nil && len(tlsAppsecConfig.Certificates) == 0 {
			log.Info("New:crowdsecLapiKey fail to get CrowdsecAppsecKey and no client certificate setup " + errAppsecKey.Error())
		}
		config.CrowdsecAppsecKey = apiAppsecKey
	}

	var tlsConfig *tls.Config
	crowdsecStreamRoute := ""
	crowdsecHeader := ""
	if config.CrowdsecMode == configuration.AloneMode {
		config.CrowdsecCapiMachineID, _ = configuration.GetVariable(config, "CrowdsecCapiMachineID")
		config.CrowdsecCapiPassword, _ = configuration.GetVariable(config, "CrowdsecCapiPassword")
		config.CrowdsecLapiScheme = configuration.HTTPS
		config.CrowdsecLapiHost = crowdsecCapiHost
		config.CrowdsecLapiPath = "/"
		config.UpdateIntervalSeconds = 7200 // 2 hours
		crowdsecStreamRoute = crowdsecCapiStreamRoute
		crowdsecHeader = crowdsecCapiHeader
	} else {
		crowdsecStreamRoute = crowdsecLapiStreamRoute
		crowdsecHeader = crowdsecLapiHeader
		tlsConfig, err = configuration.GetTLSConfigCrowdsec(config, log, false)
		if err != nil {
			log.Error("New:getTLSConfigCrowdsec fail to get tlsConfig " + err.Error())
			return nil, err
		}
		apiKey, errKey := configuration.GetVariable(config, "CrowdsecLapiKey")
		if errKey != nil && len(tlsConfig.Certificates) == 0 {
			log.Error("New:crowdsecLapiKey fail to get CrowdsecLapiKey and no client certificate setup " + errKey.Error())
			return nil, errKey
		}
		config.CrowdsecLapiKey = apiKey
		if config.CrowdsecAppsecKey == "" {
			config.CrowdsecAppsecKey = apiKey
		}
	}

	var banTemplate *template.Template
	var banTemplateContentType string
	if config.BanFilePath != "" {
		banTemplate, banTemplateContentType, _ = configuration.GetTemplate(config.BanFilePath)
	}

	bouncer := &Bouncer{
		next:     next,
		name:     name,
		template: template.New("CrowdsecBouncer").Delims("[[", "]]"),

		enabled:                   config.Enabled,
		crowdsecMode:              config.CrowdsecMode,
		appsecEnabled:             config.CrowdsecAppsecEnabled,
		appsecScheme:              config.CrowdsecAppsecScheme,
		appsecHost:                config.CrowdsecAppsecHost,
		appsecPath:                config.CrowdsecAppsecPath,
		appsecKey:                 config.CrowdsecAppsecKey,
		appsecFailureBlock:        config.CrowdsecAppsecFailureBlock,
		appsecUnreachableBlock:    config.CrowdsecAppsecUnreachableBlock,
		appsecUnreadableBodyBlock: config.CrowdsecAppsecUnreadableBodyBlock,
		appsecBodyLimit:           config.CrowdsecAppsecBodyLimit,
		appsecExcludedLocations:   appsecExcludedLocations,
		crowdsecScheme:            config.CrowdsecLapiScheme,
		crowdsecHost:              config.CrowdsecLapiHost,
		crowdsecPath:              config.CrowdsecLapiPath,
		crowdsecKey:               config.CrowdsecLapiKey,
		crowdsecMachineID:         config.CrowdsecCapiMachineID,
		crowdsecPassword:          config.CrowdsecCapiPassword,
		crowdsecScenarios:         config.CrowdsecCapiScenarios,
		updateInterval:            config.UpdateIntervalSeconds,
		streamRanges:              config.CrowdsecStreamRanges,
		redisRanges:               config.CrowdsecStreamRanges && config.RedisCacheEnabled,
		updateMaxFailure:          config.UpdateMaxFailure,
		remediationCustomHeader:   config.RemediationHeadersCustomName,
		forwardedCustomHeader:     config.ForwardedHeadersCustomName,
		defaultDecisionTimeout:    config.DefaultDecisionSeconds,
		remediationStatusCode:     config.RemediationStatusCode,
		remediationFallback:       config.RemediationFallback,
		redisUnreachableBlock:     config.RedisCacheUnreachableBlock,
		banTemplate:               banTemplate,
		banTemplateContentType:    banTemplateContentType,
		traceCustomHeader:         config.TraceHeadersCustomName,
		crowdsecStreamRoute:       crowdsecStreamRoute,
		crowdsecHeader:            crowdsecHeader,
		log:                       log,
		serverPoolStrategy: &ip.PoolStrategy{
			Checker: serverChecker,
		},
		clientPoolStrategy: &ip.PoolStrategy{
			Checker: clientChecker,
		},
		httpClient: &http.Client{
			Transport: &http.Transport{
				MaxIdleConns:        10,
				MaxIdleConnsPerHost: 10,
				IdleConnTimeout:     30 * time.Second,
				TLSClientConfig:     tlsConfig,
			},
			Timeout: time.Duration(config.HTTPTimeoutSeconds) * time.Second,
		},
		httpAppsecClient: &http.Client{
			Transport: &http.Transport{
				MaxIdleConns:        10,
				MaxIdleConnsPerHost: 10,
				IdleConnTimeout:     30 * time.Second,
				TLSClientConfig:     tlsAppsecConfig,
			},
			Timeout: configuration.GetAppsecTimeout(config),
		},
		cacheClient:   &cache.Client{},
		captchaClient: &captcha.Client{},
	}
	config.RedisCachePassword, _ = configuration.GetVariable(config, "RedisCachePassword")
	bouncer.cacheClient.New(
		log,
		config.RedisCacheEnabled,
		config.RedisCacheHost,
		config.RedisCacheReadHosts,
		config.RedisCachePassword,
		config.RedisCacheDatabase,
	)
	config.CaptchaSiteKey, _ = configuration.GetVariable(config, "CaptchaSiteKey")
	config.CaptchaSecretKey, _ = configuration.GetVariable(config, "CaptchaSecretKey")
	err = bouncer.captchaClient.New(
		log,
		bouncer.cacheClient,
		&http.Client{
			Transport: &http.Transport{MaxIdleConns: 10, MaxIdleConnsPerHost: 10, IdleConnTimeout: 30 * time.Second},
			Timeout:   time.Duration(config.HTTPTimeoutSeconds) * time.Second,
		},
		config.CaptchaProvider,
		config.CaptchaCustomJsURL,
		config.CaptchaCustomKey,
		config.CaptchaCustomResponse,
		config.CaptchaCustomValidateURL,
		config.CaptchaSiteKey,
		config.CaptchaSecretKey,
		config.RemediationHeadersCustomName,
		config.CaptchaFilePath,
		config.CaptchaGracePeriodSeconds,
	)
	if err != nil {
		log.Error("CaptchaClient not valid " + err.Error())
		return nil, err
	}
	if config.CrowdsecMode == configuration.AppsecMode {
		return bouncer, nil
	}

	if (config.CrowdsecMode == configuration.StreamMode || config.CrowdsecMode == configuration.AloneMode) && streamTicker == nil {
		if config.CrowdsecMode == configuration.AloneMode {
			if err := getToken(bouncer); err != nil {
				bouncer.log.Error("New:getToken " + err.Error())
				return nil, err
			}
		}
		if config.StreamStartupBlock {
			handleStreamTicker(bouncer)
		} else {
			go handleStreamTicker(bouncer)
		}
		streamTicker = startTicker(config.UpdateIntervalSeconds, func() {
			handleStreamTicker(bouncer)
		})
	}

	// Start metrics ticker if not already running
	if metricsTicker == nil && config.MetricsUpdateIntervalSeconds > 0 {
		lastMetricsPush = time.Now() // Initialize lastMetricsPush when starting the metrics ticker
		go handleMetricsTicker(bouncer)
		metricsTicker = startTicker(config.MetricsUpdateIntervalSeconds, func() {
			handleMetricsTicker(bouncer)
		})
	}

	bouncer.log.Debug("New initialized mode:" + config.CrowdsecMode)

	return bouncer, nil
}

// ServeHTTP principal function of plugin.
//
//nolint:nestif
func (bouncer *Bouncer) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	if !bouncer.enabled {
		bouncer.next.ServeHTTP(rw, req)
		return
	}

	// Here we check for the trusted IPs in the forwardedCustomHeader
	remoteIP, err := ip.GetRemoteIP(req, bouncer.serverPoolStrategy, bouncer.forwardedCustomHeader)
	if err != nil {
		bouncer.log.Error(fmt.Sprintf("ServeHTTP:getRemoteIp ip:%s %s", remoteIP, err.Error()))
		bouncer.handleBanServeHTTP(rw, req, remoteIP, configuration.ReasonTECH)
		return
	}
	isTrusted, err := bouncer.clientPoolStrategy.Checker.Contains(remoteIP)
	if err != nil {
		bouncer.log.Error(fmt.Sprintf("ServeHTTP:checkerContains ip:%s %s", remoteIP, err.Error()))
		bouncer.handleBanServeHTTP(rw, req, remoteIP, configuration.ReasonTECH)
		return
	}
	// if our IP is in the trusted list we bypass the next checks
	bouncer.log.Debug(fmt.Sprintf("ServeHTTP ip:%s isTrusted:%v", remoteIP, isTrusted))
	if isTrusted {
		bouncer.next.ServeHTTP(rw, req)
		return
	}

	if bouncer.crowdsecMode == configuration.AppsecMode {
		bouncer.handleNextServeHTTP(rw, req, remoteIP)
		return
	}

	// TODO This should be simplified
	if bouncer.crowdsecMode != configuration.NoneMode {
		value, cacheErr := bouncer.cacheClient.Get(remoteIP)
		if cacheErr != nil {
			cacheErrString := cacheErr.Error()
			bouncer.log.Debug(fmt.Sprintf("ServeHTTP:Get ip:%s isBanned:false %s", remoteIP, cacheErrString))
			if !bouncer.redisUnreachableBlock && cacheErrString == cache.CacheUnreachable {
				bouncer.log.Error(fmt.Sprintf("ServeHTTP:Get ip:%s redisUnreachable=true", remoteIP))
				bouncer.handleNextServeHTTP(rw, req, remoteIP)
				return
			}
			if cacheErrString != cache.CacheMiss {
				bouncer.log.Error(fmt.Sprintf("ServeHTTP:Get ip:%s %s", remoteIP, cacheErrString))
				bouncer.handleBanServeHTTP(rw, req, remoteIP, configuration.ReasonTECH)
				return
			}
		} else {
			bouncer.log.Debug(fmt.Sprintf("ServeHTTP ip:%s cache:hit isBanned:%v", remoteIP, value))
			if value == cache.NoBannedValue {
				bouncer.handleNextServeHTTP(rw, req, remoteIP)
			} else {
				bouncer.handleRemediationServeHTTP(rw, req, remoteIP, value)
			}
			return
		}
	}

	// No decision on the IP itself: a Range decision may still cover it.
	if bouncer.serveRangeDecision(rw, req, remoteIP) {
		return
	}

	// Right here if we cannot join the stream we forbid the request to go on.
	if bouncer.crowdsecMode == configuration.StreamMode || bouncer.crowdsecMode == configuration.AloneMode {
		if isCrowdsecStreamHealthy {
			bouncer.handleNextServeHTTP(rw, req, remoteIP)
		} else {
			bouncer.log.Debug(fmt.Sprintf("ServeHTTP isCrowdsecStreamHealthy:false ip:%s updateFailure:%d", remoteIP, updateFailure))
			bouncer.handleBanServeHTTP(rw, req, remoteIP, configuration.ReasonTECH)
		}
	} else {
		value, err := handleNoStreamCache(bouncer, remoteIP)
		if err != nil {
			bouncer.log.Debug("handleNoStreamCache:crowdsecQuery " + err.Error())
		}
		if value == cache.NoBannedValue {
			bouncer.handleNextServeHTTP(rw, req, remoteIP)
		} else {
			bouncer.log.Debug(fmt.Sprintf("ServeHTTP:handleNoStreamCache ip:%s isBanned:%v %s", remoteIP, value, err.Error()))
			bouncer.handleRemediationServeHTTP(rw, req, remoteIP, value)
		}
	}
}

// CUSTOM CODE.
// TODO place in another file.

// Decision Body returned from Crowdsec LAPI.
type Decision struct {
	ID        int    `json:"id"`
	Origin    string `json:"origin"`
	Type      string `json:"type"`
	Scope     string `json:"scope"`
	Value     string `json:"value"`
	Duration  string `json:"duration"`
	Scenario  string `json:"scenario"`
	Simulated bool   `json:"simulated"`
}

// Stream Body returned from Crowdsec Stream LAPI.
type Stream struct {
	Deleted []Decision `json:"deleted"`
	New     []Decision `json:"new"`
}

// Login Body returned from Crowdsec Login CAPI.
type Login struct {
	Code   int    `json:"code"`
	Token  string `json:"token"`
	Expire string `json:"expire"`
}

// To append Headers we need to call rw.WriteHeader after set any header.
func (bouncer *Bouncer) handleBanServeHTTP(rw http.ResponseWriter, req *http.Request, remoteIP, reason string) {
	bouncer.handleBanStatusServeHTTP(rw, req, remoteIP, reason, bouncer.remediationStatusCode)
}

func (bouncer *Bouncer) handleBanStatusServeHTTP(rw http.ResponseWriter, req *http.Request, remoteIP, reason string, statusCode int) {
	atomic.AddInt64(&blockedRequests, 1)

	if bouncer.remediationCustomHeader != "" {
		rw.Header().Set(bouncer.remediationCustomHeader, configuration.ActionBan)
	}
	rw.Header().Set("Content-Type", bouncer.banTemplateContentType)
	rw.Header().Set("Cache-Control", configuration.NoStore)
	rw.WriteHeader(statusCode)
	if bouncer.banTemplate == nil || req.Method == http.MethodHead {
		return
	}
	templateData := map[string]string{
		"RemediationReason": reason,
		"ClientIP":          remoteIP,
	}

	if bouncer.traceCustomHeader != "" {
		headerVal := req.Header.Get(bouncer.traceCustomHeader)

		if headerVal != "" {
			templateData["TraceID"] = headerVal
		}
	}

	err := bouncer.banTemplate.Execute(rw, templateData)

	if err != nil {
		bouncer.log.Warn("handleBanServeHTTP could not write template to ResponseWriter: " + err.Error())
	}
}

func (bouncer *Bouncer) handleCaptchaServeHTTP(rw http.ResponseWriter, req *http.Request, remoteIP string) bool {
	if bouncer.captchaClient.Check(remoteIP) {
		if bouncer.captchaClient.HasResponse(req) {
			bouncer.captchaClient.ServeSolved(rw, req)
			return true
		}
		return false
	}
	atomic.AddInt64(&blockedRequests, 1)
	bouncer.captchaClient.ServeHTTP(rw, req, remoteIP)
	return true
}

func (bouncer *Bouncer) handleRemediationServeHTTP(rw http.ResponseWriter, req *http.Request, remoteIP, remediation string) {
	bouncer.log.Debug(fmt.Sprintf("handleRemediationServeHTTP ip:%s remediation:%s", remoteIP, remediation))
	if remediation == cache.CaptchaValue && bouncer.captchaClient.Valid && req.Method != http.MethodHead {
		if !bouncer.handleCaptchaServeHTTP(rw, req, remoteIP) {
			bouncer.handleNextServeHTTP(rw, req, remoteIP)
		}
		return
	}
	bouncer.handleBanServeHTTP(rw, req, remoteIP, configuration.ReasonLAPI)
}

func (bouncer *Bouncer) handleNextServeHTTP(rw http.ResponseWriter, req *http.Request, remoteIP string) {
	if bouncer.appsecEnabled && !bouncer.isAppsecExcluded(req, remoteIP) {
		decision, err := appsecQuery(bouncer, remoteIP, req)
		if err != nil {
			bouncer.log.Debug(fmt.Sprintf("handleNextServeHTTP ip:%s isWaf:true %s", remoteIP, err.Error()))
			bouncer.handleAppsecErrorServeHTTP(rw, req, remoteIP, err)
			return
		}
		if bouncer.handleAppsecDecisionServeHTTP(rw, req, remoteIP, decision) {
			return
		}
		if strings.HasPrefix(req.URL.Path, appsecChallengePathPrefix) {
			http.NotFound(rw, req)
			return
		}
		bouncer.enableFullDuplex(rw)
	}
	bouncer.next.ServeHTTP(rw, req)
}

// enableFullDuplex stops net/http from draining the HTTP/1 body appsecQuery started reading once the response starts (#466).
func (bouncer *Bouncer) enableFullDuplex(rw http.ResponseWriter) {
	if bouncer.appsecBodyLimit <= 0 {
		return
	}
	if err := http.NewResponseController(rw).EnableFullDuplex(); err != nil {
		bouncer.log.Debug("handleNextServeHTTP:enableFullDuplex " + err.Error())
	}
}

func (bouncer *Bouncer) isAppsecExcluded(req *http.Request, remoteIP string) bool {
	if strings.HasPrefix(req.URL.Path, appsecChallengePathPrefix) || !bouncer.appsecExcludedLocations.Contains(req) {
		return false
	}
	bouncer.log.Debug(fmt.Sprintf("isAppsecExcluded ip:%s path:%s", remoteIP, req.URL.Path))
	return true
}

func (bouncer *Bouncer) handleAppsecDecisionServeHTTP(rw http.ResponseWriter, req *http.Request, remoteIP string, decision *AppSecResponse) bool {
	switch {
	case decision == nil || decision.Action == configuration.ActionAllow:
		return false
	case decision.Action == configuration.ActionChallenge:
		bouncer.handleAppsecResponseServeHTTP(rw, req, decision)
		return true
	}
	// Unknown actions, set by SetRemediation() in an AppSec hook, follow remediationFallback like LAPI decisions.
	remediation := bouncer.remediationValue(decision.Action)
	switch {
	case remediation == "":
		return false
	case remediation == cache.CaptchaValue && bouncer.captchaClient.Valid && req.Method != http.MethodHead:
		return bouncer.handleCaptchaServeHTTP(rw, req, remoteIP)
	case decision.HTTPStatus >= http.StatusOK && decision.HTTPStatus <= 599:
		// An AppSec ban with http_status set by SetReturnCode(), response with it.
		bouncer.handleBanStatusServeHTTP(rw, req, remoteIP, configuration.ReasonAPPSEC, decision.HTTPStatus)
		return true
	default:
		bouncer.handleBanServeHTTP(rw, req, remoteIP, configuration.ReasonAPPSEC)
		return true
	}
}

func (bouncer *Bouncer) handleAppsecErrorServeHTTP(rw http.ResponseWriter, req *http.Request, remoteIP string, err error) {
	switch {
	case !errors.Is(err, errAppsecGetBody):
		bouncer.handleBanServeHTTP(rw, req, remoteIP, configuration.ReasonAPPSEC)
	case req.Context().Err() != nil:
		rw.WriteHeader(statusClientClosedRequest)
	default:
		rw.WriteHeader(http.StatusBadRequest)
	}
}

func (bouncer *Bouncer) handleAppsecResponseServeHTTP(rw http.ResponseWriter, req *http.Request, decision *AppSecResponse) {
	if !strings.HasPrefix(req.URL.Path, appsecChallengePathPrefix) {
		atomic.AddInt64(&blockedRequests, 1)
	}

	// The challenge's own headers, set by CrowdSec, may replace this one.
	rw.Header().Set("Cache-Control", configuration.NoStore)
	for name, values := range decision.UserHeaders {
		rw.Header().Del(name)
		for _, value := range values {
			rw.Header().Add(name, value)
		}
	}
	for _, cookie := range decision.UserCookies {
		rw.Header().Add("Set-Cookie", cookie)
	}
	if bouncer.remediationCustomHeader != "" {
		rw.Header().Set(bouncer.remediationCustomHeader, configuration.ActionChallenge)
	}
	rw.WriteHeader(decision.HTTPStatus)

	if req.Method == http.MethodHead {
		return
	}
	if _, err := rw.Write([]byte(decision.UserBodyContent)); err != nil {
		bouncer.log.Warn("handleAppsecResponseServeHTTP could not write appsec response: " + err.Error())
	}
}

func handleStreamTicker(bouncer *Bouncer) {
	// Ticks start a goroutine each: skip one while the previous update still runs.
	if !streamUpdate.TryLock() {
		bouncer.log.Debug("handleStreamTicker:previousUpdateRunning")
		return
	}
	defer streamUpdate.Unlock()
	if err := handleStreamCache(bouncer); err != nil {
		bouncer.log.Warn(fmt.Sprintf("handleStreamTicker updateFailure:%d isCrowdsecStreamHealthy:%t %s", updateFailure, isCrowdsecStreamHealthy, err.Error()))
		if bouncer.updateMaxFailure != -1 && updateFailure >= bouncer.updateMaxFailure && isCrowdsecStreamHealthy {
			isCrowdsecStreamHealthy = false
			bouncer.log.Error(fmt.Sprintf("handleStreamTicker:error updateFailure:%d %s", updateFailure, err.Error()))
		}
		updateFailure++
	} else {
		isCrowdsecStreamHealthy = true
		updateFailure = 0
	}
}

func handleMetricsTicker(bouncer *Bouncer) {
	if err := reportMetrics(bouncer); err != nil {
		bouncer.log.Error("handleMetricsTicker:reportMetrics " + err.Error())
	}
}

func startTicker(updateInterval int64, work func()) *time.Ticker {
	ticker := time.NewTicker(time.Duration(updateInterval) * time.Second)
	go runTicker(ticker.C, work)
	return ticker
}

func runTicker(ticks <-chan time.Time, work func()) {
	for range ticks {
		go work()
	}
}

// We are now in none or live mode.
func handleNoStreamCache(bouncer *Bouncer, remoteIP string) (string, error) {
	isLiveMode := bouncer.crowdsecMode == configuration.LiveMode
	routeURL := url.URL{
		Scheme:   bouncer.crowdsecScheme,
		Host:     bouncer.crowdsecHost,
		Path:     bouncer.crowdsecPath + crowdsecLapiRoute,
		RawQuery: fmt.Sprintf("ip=%v", remoteIP),
	}
	body, err := crowdsecQuery(bouncer, routeURL.String(), nil)
	if err != nil {
		if bouncer.updateMaxFailure == -1 {
			return cache.NoBannedValue, err
		}
		return cache.BannedValue, err
	}

	if bytes.Equal(body, []byte("null")) {
		if isLiveMode {
			bouncer.cacheClient.Set(remoteIP, cache.NoBannedValue, bouncer.defaultDecisionTimeout)
		}
		return cache.NoBannedValue, nil
	}

	var decisions []Decision
	err = json.Unmarshal(body, &decisions)
	if err != nil {
		return cache.BannedValue, fmt.Errorf("handleNoStreamCache:parseBody %w", err)
	}
	var decision Decision
	value := ""
	for _, d := range decisions {
		remediation := bouncer.remediationValue(d.Type)
		if remediation == "" {
			continue
		}
		decision, value = d, remediation
		if value == cache.BannedValue {
			break
		}
	}
	if value == "" {
		if isLiveMode {
			bouncer.cacheClient.Set(remoteIP, cache.NoBannedValue, bouncer.defaultDecisionTimeout)
		}
		return cache.NoBannedValue, nil
	}
	duration, err := time.ParseDuration(decision.Duration)
	if err != nil {
		return cache.BannedValue, fmt.Errorf("handleNoStreamCache:parseDuration %w", err)
	}
	if isLiveMode && bouncer.defaultDecisionTimeout > 0 {
		durationSecond := int64(duration.Seconds())
		if bouncer.defaultDecisionTimeout < durationSecond {
			durationSecond = bouncer.defaultDecisionTimeout
		}
		bouncer.cacheClient.Set(remoteIP, value, durationSecond)
	}
	return value, errors.New("handleNoStreamCache:banned")
}

func (bouncer *Bouncer) remediationValue(decisionType string) string {
	switch {
	case decisionType == configuration.ActionAllow:
		return ""
	case decisionType == configuration.ActionBan:
		return cache.BannedValue
	case decisionType == configuration.ActionCaptcha && bouncer.captchaClient.Valid:
		return cache.CaptchaValue
	}
	bouncer.log.Info(fmt.Sprintf("remediationValue:unknownType type:%s fallback:%s", decisionType, bouncer.remediationFallback))
	switch {
	case bouncer.remediationFallback == configuration.ActionIgnore:
		return ""
	case bouncer.remediationFallback == configuration.ActionCaptcha && bouncer.captchaClient.Valid:
		return cache.CaptchaValue
	default:
		return cache.BannedValue
	}
}

func getToken(bouncer *Bouncer) error {
	loginURL := url.URL{
		Scheme: bouncer.crowdsecScheme,
		Host:   bouncer.crowdsecHost,
		Path:   crowdsecCapiLoginRoute,
	}

	// Move the login-specific payload here
	loginData := []byte(fmt.Sprintf(
		`{"machine_id": "%v","password": "%v","scenarios": ["%v"]}`,
		bouncer.crowdsecMachineID,
		bouncer.crowdsecPassword,
		strings.Join(bouncer.crowdsecScenarios, `","`),
	))

	body, err := crowdsecQuery(bouncer, loginURL.String(), loginData)
	if err != nil {
		return err
	}
	var login Login
	err = json.Unmarshal(body, &login)
	if err != nil {
		return fmt.Errorf("getToken:parseBody %w", err)
	}
	if login.Code == http.StatusOK && len(login.Token) > 0 {
		bouncer.crowdsecKey = login.Token
		return nil
	}
	bouncer.log.Warn(fmt.Sprintf("getToken statusCode:%d", login.Code))
	return fmt.Errorf("getToken statusCode:%d", login.Code)
}

func handleStreamCache(bouncer *Bouncer) error {
	// TODO clean properly on exit.
	// Instead of blocking the goroutine interval for all the secondary node,
	// if the master service is shut down, other goroutine can take the lead
	// because updated routine information is in the cache
	// To avoid every instance trying to update the cache, set 1 second at least
	leaseDuration := bouncer.updateInterval - 1
	if leaseDuration < 1 {
		leaseDuration = 1
	}
	// Atomic, so two instances cannot take the lease at once.
	won, err := bouncer.cacheClient.SetNX(cacheTimeoutKey, cache.NoBannedValue, leaseDuration)
	if err != nil {
		return err
	}
	// After the lease, so a new lease holder starts from what the previous one published.
	sharedVersion, sharedRangesOK := "", true
	if bouncer.redisRanges {
		if sharedVersion, sharedRangesOK, err = loadSharedRanges(bouncer); err != nil {
			return err
		}
	}
	if !won {
		bouncer.log.Debug("handleStreamCache:alreadyUpdated")
		isCrowdsecStreamStartup = false
		return nil
	}
	// A full pull also republishes shared ranges that are missing or unreadable.
	startup := !isCrowdsecStreamHealthy || isCrowdsecStreamStartup || !sharedRangesOK
	query := fmt.Sprintf("startup=%t", startup)
	// LAPI returns only Ip-scope decisions unless scopes is set.
	if bouncer.streamRanges {
		query += "&scopes=ip,range"
	}
	streamRouteURL := url.URL{
		Scheme:   bouncer.crowdsecScheme,
		Host:     bouncer.crowdsecHost,
		Path:     bouncer.crowdsecPath + bouncer.crowdsecStreamRoute,
		RawQuery: query,
	}
	body, err := crowdsecQuery(bouncer, streamRouteURL.String(), nil)
	if err != nil {
		return err
	}
	var stream Stream
	err = json.Unmarshal(body, &stream)
	if err != nil {
		return fmt.Errorf("handleStreamCache:parseBody %w", err)
	}
	if applyStreamDecisions(bouncer, stream, startup) && bouncer.redisRanges {
		publishRanges(bouncer, sharedVersion)
	}
	bouncer.log.Debug("handleStreamCache:updated")
	isCrowdsecStreamStartup = false
	return nil
}

const (
	rangesDataKey    = "ranges:data"
	rangesVersionKey = "ranges:version"
	rangesTTL        = 10 * 365 * 24 * 3600
)

// publishRanges shares this instance's range decisions with the others through Redis, unless the shared
// version moved on since this pull started (sharedVersion). Whenever it cannot, it leaves no version,
// and the next lease holder pulls everything again.
func publishRanges(bouncer *Bouncer, sharedVersion string) {
	// The version is removed first, so a failed write below cannot leave older data looking current.
	current, _ := bouncer.cacheClient.Get(rangesVersionKey)
	bouncer.cacheClient.Delete(rangesVersionKey)
	if current != sharedVersion {
		// Another instance published during this pull: each holds changes the other lacks.
		bouncer.log.Info("handleStreamCache:publishRanges the shared version changed during this pull, the next pull is a full one")
		return
	}
	version := strconv.FormatInt(time.Now().UnixNano(), 10)
	bouncer.cacheClient.Set(rangesDataKey, rangeDecisions.Encode(version), rangesTTL)
	bouncer.cacheClient.Set(rangesVersionKey, version, rangesTTL)
	rangesVersion = version
	bouncer.log.Debug(fmt.Sprintf("handleStreamCache:publishRanges version:%s ranges:%d", version, rangeDecisions.Len()))
}

// loadSharedRanges loads the ranges another instance published, when their version changed, and
// returns the shared version. It reports false when they are missing or unreadable, so the lease
// holder pulls everything again.
func loadSharedRanges(bouncer *Bouncer) (string, bool, error) {
	version, err := bouncer.cacheClient.Get(rangesVersionKey)
	if err != nil {
		if err.Error() == cache.CacheMiss {
			return "", false, nil
		}
		return "", false, fmt.Errorf("handleStreamCache:loadSharedRanges %w", err)
	}
	if version == rangesVersion {
		return version, true, nil
	}
	data, err := bouncer.cacheClient.Get(rangesDataKey)
	if err == nil {
		err = rangeDecisions.Decode(data, version, time.Now())
	}
	if err != nil {
		bouncer.log.Error("handleStreamCache:loadSharedRanges " + err.Error())
		return version, false, nil //nolint:nilerr // unreadable shared ranges trigger a full pull, not a failure
	}
	rangesVersion = version
	bouncer.log.Debug(fmt.Sprintf("handleStreamCache:loadSharedRanges version:%s ranges:%d", version, rangeDecisions.Len()))
	return version, true, nil
}

// applyStreamDecisions writes a stream pull into the IP cache and the range decisions, and reports
// whether the ranges changed. Deletions run before additions so a decision replaced within one pull is enforced.
func applyStreamDecisions(bouncer *Bouncer, stream Stream, startup bool) bool {
	rangesChanged := bouncer.streamRanges && startup
	if rangesChanged {
		// A startup pull is the full list: ranges deleted while the stream was down must go.
		rangeDecisions.Clear()
	}
	for _, decision := range stream.Deleted {
		if bouncer.streamRanges && isRangeScope(decision.Scope) {
			rangeDecisions.Delete(decision.Value, decision.Type)
			rangesChanged = true
			continue
		}
		key := ip.Canonical(decision.Value)
		if key != "" && bouncer.remediationValue(decision.Type) != "" {
			bouncer.cacheClient.Delete(key)
		}
	}
	skipped := 0
	for _, decision := range stream.New {
		duration, err := time.ParseDuration(decision.Duration)
		value := bouncer.remediationValue(decision.Type)
		if err != nil || value == "" {
			continue
		}
		if bouncer.streamRanges && isRangeScope(decision.Scope) {
			rangesChanged = true
			d := ip.Range{CIDR: decision.Value, Type: decision.Type, Value: value, Expires: time.Now().Add(duration)}
			if err := rangeDecisions.Set(d); err != nil {
				bouncer.log.Info("handleStreamCache:range " + err.Error())
			}
			continue
		}
		key := ip.Canonical(decision.Value)
		if key == "" {
			skipped++
			continue
		}
		bouncer.cacheClient.Set(key, value, int64(duration.Seconds()))
	}
	if skipped > 0 {
		bouncer.log.Info(fmt.Sprintf("handleStreamCache:skipped %d decisions whose value is not an IP", skipped))
	}
	if rangesChanged {
		rangeDecisions.Rebuild(time.Now())
	}
	return rangesChanged
}

// serveRangeDecision answers the request when crowdsecStreamRanges is on and
// a Range decision covers remoteIP. It reports whether it did.
func (bouncer *Bouncer) serveRangeDecision(rw http.ResponseWriter, req *http.Request, remoteIP string) bool {
	if !bouncer.streamRanges {
		return false
	}
	remediation, inRange := rangeDecisions.Get(remoteIP, time.Now())
	if !inRange {
		return false
	}
	bouncer.log.Debug(fmt.Sprintf("ServeHTTP ip:%s range:hit remediation:%s", remoteIP, remediation))
	bouncer.handleRemediationServeHTTP(rw, req, remoteIP, remediation)
	return true
}

// isRangeScope reports whether a decision scope is CrowdSec's Range (CIDR).
func isRangeScope(scope string) bool {
	return strings.EqualFold(scope, "range")
}

func isReverseProxyError(statusCode int) bool {
	return statusCode == http.StatusBadGateway ||
		statusCode == http.StatusServiceUnavailable ||
		statusCode == http.StatusGatewayTimeout
}

func crowdsecQuery(bouncer *Bouncer, stringURL string, data []byte) ([]byte, error) {
	var req *http.Request
	if len(data) > 0 {
		req, _ = http.NewRequest(http.MethodPost, stringURL, bytes.NewBuffer(data))
	} else {
		req, _ = http.NewRequest(http.MethodGet, stringURL, nil)
	}
	req.Header.Set(bouncer.crowdsecHeader, bouncer.crowdsecKey)
	req.Header.Set("User-Agent", "Crowdsec-Bouncer-Traefik-Plugin/"+pluginVersion)

	res, err := bouncer.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("crowdsecQuery:unreachable url:%s %w", stringURL, err)
	}
	defer func() {
		// net/http returns a conn to the idle pool once its body has been read to EOF, closing early discards it.
		// Drain the body from the non-200 paths, which return earlier, keep their connections too.
		if _, errDrain := io.Copy(io.Discard, res.Body); errDrain != nil {
			bouncer.log.Debug("crowdsecQuery:drainBody " + errDrain.Error())
		}
		if errClose := res.Body.Close(); errClose != nil {
			bouncer.log.Error("crowdsecQuery:closeBody " + errClose.Error())
		}
	}()
	if isReverseProxyError(res.StatusCode) {
		return nil, fmt.Errorf("crowdsecQuery:unreachable url:%s statusCode:%d", stringURL, res.StatusCode)
	}
	if res.StatusCode == http.StatusUnauthorized && bouncer.crowdsecMode == configuration.AloneMode {
		if errToken := getToken(bouncer); errToken != nil {
			return nil, fmt.Errorf("crowdsecQuery:renewToken url:%s %w", stringURL, errToken)
		}
		return crowdsecQuery(bouncer, stringURL, nil)
	}

	// Check if the status code starts with 2
	statusStr := strconv.Itoa(res.StatusCode)
	if len(statusStr) < 1 || statusStr[0] != '2' {
		return nil, fmt.Errorf("crowdsecQuery method:%s url:%s, statusCode:%d (expected: 2xx)", req.Method, stringURL, res.StatusCode)
	}

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, fmt.Errorf("crowdsecQuery:readBody %w", err)
	}
	return body, nil
}

// isStreamingContentType reports whether the Content-Type is a gRPC or Connect stream.
func isStreamingContentType(contentType string) bool {
	mediaType, _, _ := strings.Cut(contentType, ";")
	mediaType = strings.TrimSpace(strings.ToLower(mediaType))
	return mediaType == "application/grpc" ||
		strings.HasPrefix(mediaType, "application/grpc+") ||
		strings.HasPrefix(mediaType, "application/connect+")
}

// isBodyUnreadable reports whether the request body cannot be buffered for the Appsec query: an
// HTTP/2 or HTTP/3 request without a Content-Length that is a gRPC or Connect stream, which may
// never reach EOF, or whose method takes no body.
func isBodyUnreadable(httpReq *http.Request) bool {
	if httpReq.Body == nil || httpReq.Body == http.NoBody || httpReq.ProtoMajor < 2 || httpReq.ContentLength >= 0 {
		return false
	}
	if !isMethodWithBody(httpReq.Method) {
		return true
	}
	contentTypes := httpReq.Header.Values("Content-Type")
	return len(contentTypes) == 1 && isStreamingContentType(contentTypes[0])
}

// isMethodWithBody reports whether the HTTP method carries a request body that AppSec should buffer or drop.
func isMethodWithBody(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return true
	default:
		return false
	}
}

//nolint:nilnil,gocyclo,funlen,gocognit
func appsecQuery(bouncer *Bouncer, ip string, httpReq *http.Request) (*AppSecResponse, error) {
	routeURL := url.URL{
		Scheme: bouncer.appsecScheme,
		Host:   bouncer.appsecHost,
		Path:   bouncer.appsecPath,
	}
	var req *http.Request
	switch {
	case isBodyUnreadable(httpReq):
		if bouncer.appsecUnreadableBodyBlock && isMethodWithBody(httpReq.Method) {
			return nil, errors.New("appsecQuery:unreadableBody dropped")
		}
		req, _ = http.NewRequest(http.MethodGet, routeURL.String(), nil)
	case bouncer.appsecBodyLimit > 0 && httpReq.Body != nil:
		bodyBytes, err := io.ReadAll(io.LimitReader(httpReq.Body, bouncer.appsecBodyLimit))
		if err != nil {
			return nil, fmt.Errorf("%w %w", errAppsecGetBody, err)
		}
		// Restore the body; both readers only read bodyBytes. Below the limit LimitReader
		// hit EOF, so bodyBytes replaces the original Body, which net/http may close once
		// the response starts (#466); at the limit, the tail is still in the original Body.
		if int64(len(bodyBytes)) < bouncer.appsecBodyLimit {
			httpReq.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		} else {
			httpReq.Body = io.NopCloser(io.MultiReader(bytes.NewReader(bodyBytes), httpReq.Body))
		}
		req, _ = http.NewRequest(http.MethodPost, routeURL.String(), bytes.NewReader(bodyBytes))
	default:
		req, _ = http.NewRequest(http.MethodGet, routeURL.String(), nil)
	}

	for key, headers := range httpReq.Header {
		// The X-Crowdsec-Appsec-* headers are the protocol between the bouncer and AppSec:
		// a client must not set any of them, such as the transaction id of AppSec's logs.
		if strings.HasPrefix(http.CanonicalHeaderKey(key), crowdsecAppsecHeaderPrefix) {
			continue
		}
		for _, value := range headers {
			req.Header.Add(key, value)
		}
	}
	req.Header.Set(crowdsecAppsecHeader, bouncer.appsecKey)
	req.Header.Set(crowdsecAppsecIPHeader, ip)
	req.Header.Set(crowdsecAppsecVerbHeader, httpReq.Method)
	req.Header.Set(crowdsecAppsecHostHeader, httpReq.Host)
	// AppSec expects the request target in origin-form: CrowdSec >= 1.8.3 drops an absolute URI as malformed_uri.
	req.Header.Set(crowdsecAppsecURIHeader, httpReq.URL.RequestURI())
	req.Header.Set(crowdsecAppsecUserAgent, httpReq.Header.Get("User-Agent"))
	if httpReq.ProtoMajor > 0 {
		req.Header.Set(crowdsecAppsecHTTPVersionHeader, fmt.Sprintf("%d%d", httpReq.ProtoMajor, httpReq.ProtoMinor))
	}
	req.Header.Set("User-Agent", "Crowdsec-Bouncer-Traefik-Plugin/"+pluginVersion)

	res, err := bouncer.httpAppsecClient.Do(req)
	if err != nil {
		bouncer.log.Error("appsecQuery:unreachable " + err.Error())
		if bouncer.appsecUnreachableBlock {
			return nil, fmt.Errorf("appsecQuery:unreachable %w", err)
		}
		return nil, nil
	}
	defer func() {
		// net/http returns a conn to the idle pool once its body has been read to EOF, closing early discards it.
		// Drain the body from the non-200 paths, which return earlier, keep their connections too.
		if _, errDrain := io.Copy(io.Discard, res.Body); errDrain != nil {
			bouncer.log.Debug("appsecQuery:drainBody " + errDrain.Error())
		}
		if errClose := res.Body.Close(); errClose != nil {
			bouncer.log.Error("appsecQuery:closeBody " + errClose.Error())
		}
	}()
	if isReverseProxyError(res.StatusCode) {
		bouncer.log.Error(fmt.Sprintf("appsecQuery:unreachable statusCode:%d", res.StatusCode))
		if bouncer.appsecUnreachableBlock {
			return nil, fmt.Errorf("appsecQuery:unreachable statusCode:%d", res.StatusCode)
		}
		return nil, nil
	}
	switch res.StatusCode {
	case http.StatusOK:
		return nil, nil
	case http.StatusForbidden:
		body, err := io.ReadAll(io.LimitReader(res.Body, appsecResponseBodyLimit+1))
		if err != nil {
			return nil, fmt.Errorf("appsecQuery:readBody %w", err)
		}
		if int64(len(body)) > appsecResponseBodyLimit {
			bouncer.log.Debug("appsecQuery:responseBodyTooLarge")
			return nil, errors.New("appsecQuery:responseBodyTooLarge statusCode:403")
		}
		body = bytes.TrimSpace(body)
		if len(body) == 0 {
			return nil, errors.New("appsecQuery:responseBodyMissing statusCode:403")
		}

		var decision AppSecResponse
		if err := json.Unmarshal(body, &decision); err != nil {
			return nil, fmt.Errorf("appsecQuery:parseBody %w", err)
		}
		if decision.Action == "" || decision.HTTPStatus == 0 {
			return nil, errors.New("appsecQuery:responseAppsecKeysMissing")
		}
		if decision.Action == configuration.ActionChallenge && decision.UserBodyContent == "" {
			return nil, errors.New("appsecQuery:challengeBodyMissing")
		}
		return &decision, nil
	default:
		bouncer.log.Info(fmt.Sprintf("appsecQuery:unexpectedStatus statusCode:%d", res.StatusCode))
		if bouncer.appsecFailureBlock {
			return nil, fmt.Errorf("appsecQuery: statusCode:%d", res.StatusCode)
		}
		return nil, nil
	}
}

func reportMetrics(bouncer *Bouncer) error {
	now := time.Now()
	currentCount := atomic.LoadInt64(&blockedRequests)
	windowSizeSeconds := int(now.Sub(lastMetricsPush).Seconds())

	bouncer.log.Debug(fmt.Sprintf("reportMetrics: blocked_requests=%d window_size=%ds", currentCount, windowSizeSeconds))

	metrics := map[string]interface{}{
		"remediation_components": []map[string]interface{}{
			{
				"version": pluginVersion,
				"type":    "bouncer",
				"name":    "traefik_plugin",
				"metrics": []map[string]interface{}{
					{
						"items": []map[string]interface{}{
							{
								"name":  "dropped",
								"value": currentCount,
								"unit":  "request",
								"labels": map[string]string{
									"type": "traefik_plugin",
								},
							},
						},
						"meta": map[string]interface{}{
							"window_size_seconds": windowSizeSeconds,
							"utc_now_timestamp":   now.Unix(),
						},
					},
				},
				"utc_startup_timestamp": time.Now().Unix(),
				"feature_flags":         []string{},
				"os": map[string]string{
					"name":    "unknown",
					"version": "unknown",
				},
			},
		},
	}

	data, err := json.Marshal(metrics)
	if err != nil {
		return fmt.Errorf("reportMetrics:marshal %w", err)
	}

	metricsURL := url.URL{
		Scheme: bouncer.crowdsecScheme,
		Host:   bouncer.crowdsecHost,
		Path:   bouncer.crowdsecPath + crowdsecLapiMetricsRoute,
	}

	_, err = crowdsecQuery(bouncer, metricsURL.String(), data)
	if err != nil {
		return fmt.Errorf("reportMetrics:query %w", err)
	}

	atomic.StoreInt64(&blockedRequests, 0)
	lastMetricsPush = now
	return nil
}
