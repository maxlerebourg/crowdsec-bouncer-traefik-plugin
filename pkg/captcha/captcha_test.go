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

func TestClient_NewRejectsAMissingTemplate(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, path := range []string{"", "missing.html"} {
		client := &Client{}
		err := client.New(log, nil, &http.Client{}, configuration.HcaptchaProvider, "", "", "", "", "site", "secret", "", path, 60)
		if err == nil || client.Valid {
			t.Errorf("New() with template %q: error = %v, Valid = %v", path, err, client.Valid)
		}
	}
	client := &Client{}
	if err := client.New(log, nil, &http.Client{}, "", "", "", "", "", "", "", "", "", 60); err != nil || client.Valid {
		t.Errorf("New() without provider: error = %v, Valid = %v", err, client.Valid)
	}
}
