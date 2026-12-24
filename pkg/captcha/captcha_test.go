package captcha

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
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

func TestClient_Validate(t *testing.T) {
	var tokens []string
	provider := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		tokens = append(tokens, r.PostFormValue("response"))
		rw.Header().Set("Content-Type", "application/json")
		_, _ = rw.Write([]byte(`{"success":true}`))
	}))
	defer provider.Close()
	client := &Client{
		infoProvider: &infoProvider{response: "response-captcha", validate: provider.URL},
		httpClient:   provider.Client(),
		log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	form := "application/x-www-form-urlencoded"
	multipartBody := "--b\r\nContent-Disposition: form-data; name=\"response-captcha\"\r\n\r\ntoken\r\n" +
		"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"f\"\r\n\r\n" + strings.Repeat("x", 1<<20) + "\r\n--b--\r\n"

	tests := []struct {
		name        string
		target      string
		contentType string
		body        string
		length      int64
		want        bool
	}{
		{name: "captcha form", contentType: form, body: "response-captcha=token", want: true},
		{name: "form with charset", contentType: form + "; charset=UTF-8", body: "response-captcha=token", want: true},
		{name: "unknown length", contentType: form, body: "response-captcha=token", length: -1, want: true},
		{name: "unknown length too large", contentType: form, body: "response-captcha=token&" + strings.Repeat("a", responseFormLimit), length: -1},
		{name: "too large", contentType: form, body: "response-captcha=token&" + strings.Repeat("a", responseFormLimit)},
		{name: "multipart", contentType: "multipart/form-data; boundary=b", body: multipartBody},
		{name: "query string only", target: "/page?response-captcha=token", contentType: form, body: "name=value"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tokens = nil
			target := tt.target
			if target == "" {
				target = "/page"
			}
			req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(tt.body))
			req.Header.Set("Content-Type", tt.contentType)
			if tt.length != 0 {
				req.ContentLength = tt.length
			}
			got, err := client.Validate(req)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("Validate() = %v, want %v", got, tt.want)
			}
			if tt.want && (len(tokens) != 1 || tokens[0] != "token") {
				t.Errorf("provider received %q, want [token]", tokens)
			}
			if !tt.want && len(tokens) != 0 {
				t.Errorf("provider called with %q", tokens)
			}
			if req.MultipartForm != nil || req.PostForm != nil {
				t.Error("Validate() parsed the request form")
			}
		})
	}
}

func TestClient_ServeSolved(t *testing.T) {
	client := &Client{}
	tests := []struct {
		target string
		want   string
	}{
		{target: "/page?a=1", want: "/page?a=1"},
		{target: "/", want: "/"},
		{target: "/dir/", want: "/dir/"},
		{target: "//evil.example/landing?a=1", want: "/evil.example/landing?a=1"},
		{target: "/\\evil.example/landing", want: "/%5Cevil.example/landing"},
		{target: "/./%5Cevil.example", want: "/%5Cevil.example"},
		{target: "/.//evil.example", want: "/evil.example"},
		{target: "http://evil.example/landing", want: "/landing"},
	}
	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			req.URL, _ = url.ParseRequestURI(tt.target)
			rw := httptest.NewRecorder()
			client.ServeSolved(rw, req)
			if rw.Code != http.StatusFound || rw.Header().Get("Location") != tt.want {
				t.Errorf("got %d %q, want 302 %q", rw.Code, rw.Header().Get("Location"), tt.want)
			}
		})
	}
}
