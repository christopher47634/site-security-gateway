package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/christopher47634/site-security-gateway/guard"
)

// Use Go's localhost test certificate and verify its identity on every connection.
func TestMarketTLS(t *testing.T) {
	cfg, err := guard.ReadConfig("sites.json")
	if err != nil {
		t.Fatal(err)
	}
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	cert := fixture.TLS.Certificates[0]
	fixture.Close()
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, kind string, data []byte) string {
		filename := filepath.Join(dir, name)
		if err := os.WriteFile(filename, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return filename
	}
	cfg.TLS = &guard.TLSFiles{Cert: write("cert.pem", "CERTIFICATE", cert.Certificate[0]), Key: write("key.pem", "PRIVATE KEY", keyDER)}
	// Reserve distinct ephemeral ports for this test process before starting Run.
	first, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	second, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		first.Close()
		t.Fatal(err)
	}
	cfg.Listen, cfg.Admin = first.Addr().String(), second.Addr().String()
	first.Close()
	second.Close()
	cfg.MaxConnections = 1
	site := &cfg.Sites[0]
	site.PeerBurst = 100
	site.LongQuota = &guard.Quota{Capacity: 20, RefillSeconds: 3600}
	key := strings.Repeat("a", 32)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- guard.Run(ctx, cfg, map[string]http.Handler{site.Host: marketAPI(key)}) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	roots := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(parsed)
	tlsClient := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, ServerName: "127.0.0.1"}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsClient, DisableKeepAlives: true}, Timeout: 2 * time.Second}
	readyURL := "http://" + cfg.Admin + "/healthz"
	deadline := time.Now().Add(3 * time.Second)
	for {
		res, err := client.Get(readyURL)
		if err == nil {
			res.Body.Close()
			if res.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("admin startup timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}
	held, err := tls.Dial("tcp", cfg.Listen, tlsClient)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	blocked, err := tls.DialWithDialer(&net.Dialer{Timeout: 200 * time.Millisecond}, "tcp", cfg.Listen, tlsClient)
	if err == nil {
		blocked.Close()
		t.Fatal("second TLS connection admitted while first open")
	}
	if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatalf("expected connection budget wait: %v", err)
	}
	held.Close()
	for _, tc := range []struct {
		method, key string
		status      int
	}{{"POST", key, 405}, {"GET", "", 401}, {"GET", key, 200}, {"GET", key, 429}} {
		req, err := http.NewRequest(tc.method, "https://"+cfg.Listen+"/api/quotes", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = site.Host
		if tc.key != "" {
			req.Header.Set("Authorization", "Bearer "+tc.key)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != tc.status {
			t.Fatalf("%s: %d %s %v", tc.method, res.StatusCode, body, err)
		}
		if tc.status == 200 && !strings.Contains(string(body), `"source":"fixture"`) {
			t.Fatal("unexpected business response")
		}
		if tc.status == 429 && res.Header.Get("Retry-After") == "" {
			t.Fatal("missing backoff")
		}
	}
	res, err := client.Get("http://" + cfg.Admin + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil || !strings.Contains(string(body), fmt.Sprintf("gateway_client_limited_total{site=%q} 1", site.Host)) {
		t.Fatal("missing quota metric")
	}
}
