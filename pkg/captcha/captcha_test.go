package captcha

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	configuration "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pkg/configuration"
)

func TestClient_HasResponse(t *testing.T) {
	client := &Client{infoProvider: &infoProvider{response: "response-captcha"}}
	form := "application/x-www-form-urlencoded"

	tests := []struct {
		name        string
		method      string
		contentType string
		body        string
		length      int64
		want        bool
	}{
		{name: "captcha form", method: http.MethodPost, contentType: form, body: "response-captcha=token", want: true},
		{name: "other form", method: http.MethodPost, contentType: form, body: "name=value"},
		{name: "get", method: http.MethodGet, contentType: form, body: "response-captcha=token"},
		{name: "json", method: http.MethodPost, contentType: "application/json", body: `{"response-captcha":"token"}`},
		{name: "unknown length", method: http.MethodPost, contentType: form, body: "response-captcha=token", length: -1},
		{name: "too large", method: http.MethodPost, contentType: form, body: "response-captcha=token&" + strings.Repeat("a", responseFormLimit)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, "http://example.com/page", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", tt.contentType)
			if tt.length != 0 {
				req.ContentLength = tt.length
			}
			if got := client.HasResponse(req); got != tt.want {
				t.Errorf("HasResponse() = %v, want %v", got, tt.want)
			}
			body, _ := io.ReadAll(req.Body)
			if string(body) != tt.body {
				t.Errorf("body after HasResponse() = %q, want %q", body, tt.body)
			}
		})
	}
}

func TestClient_ResponsesAreNotCacheable(t *testing.T) {
	tmpl, contentType, err := configuration.GetTemplate("../../captcha.html")
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{
		infoProvider:        infoProviders[configuration.HcaptchaProvider],
		template:            tmpl,
		templateContentType: contentType,
		log:                 slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	page := httptest.NewRecorder()
	client.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/page", nil), "192.0.2.1")
	solved := httptest.NewRecorder()
	client.ServeSolved(solved, httptest.NewRequest(http.MethodPost, "/page", nil))
	for name, rw := range map[string]*httptest.ResponseRecorder{"captcha page": page, "solved redirect": solved} {
		if got := rw.Header().Get("Cache-Control"); got != configuration.NoStore {
			t.Errorf("%s: Cache-Control = %q", name, got)
		}
	}
}
