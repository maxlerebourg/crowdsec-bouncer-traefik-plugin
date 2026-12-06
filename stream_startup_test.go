package crowdsec_bouncer_traefik_plugin //nolint:revive,stylecheck

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	configuration "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/pkg/configuration"
)

// A first stream update that never finishes, here on a Redis that accepts connections and
// never answers, must not keep New() from returning: Traefik builds the middlewares while it
// applies a configuration. The update counts as a failure, so requests are blocked.
func TestNewDoesNotWaitForeverForTheFirstStreamUpdate(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// The connections stay open until the test binary exits: the stuck update keeps waiting
	// instead of failing later and changing the stream health of the tests that follow.
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, conn) }()
		}
	}()
	t.Cleanup(func() {
		if streamTicker != nil {
			streamTicker.Stop()
			streamTicker = nil
		}
		isCrowdsecStreamHealthy = true
		isCrowdsecStreamStartup = true
		updateFailure = 0
	})

	cfg := CreateConfig()
	cfg.Enabled = true
	cfg.CrowdsecMode = configuration.StreamMode
	cfg.CrowdsecLapiKey = "test"
	cfg.HTTPTimeoutSeconds = 1
	cfg.MetricsUpdateIntervalSeconds = 0
	cfg.RedisCacheEnabled = true
	cfg.RedisCacheHost = listener.Addr().String()

	start := time.Now()
	done := make(chan error, 1)
	go func() {
		_, err := New(context.Background(), http.NotFoundHandler(), cfg, "stream-startup")
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("New() did not return")
	}
	if elapsed := time.Since(start); elapsed < 2*time.Second {
		t.Errorf("New() returned after %s, before the startup timeout", elapsed)
	}
	if isCrowdsecStreamHealthy {
		t.Error("expected the stream to be unhealthy, so that requests are blocked")
	}
}
