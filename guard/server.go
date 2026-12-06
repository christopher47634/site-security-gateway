package guard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	"golang.org/x/net/netutil"
)

// validateListeners prevents accidental cleartext exposure when binding a new address.
func validateListeners(c Config) error {
	adminHost, _, err := net.SplitHostPort(c.Admin)
	if err != nil || !net.ParseIP(adminHost).IsLoopback() {
		return errors.New("admin must bind to a loopback IP and port")
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("invalid listen address: %w", err)
	}
	ip := net.ParseIP(host)
	if c.TLS == nil && !ip.IsLoopback() && !(c.ProxyOnly && ip.IsPrivate()) {
		return errors.New("cleartext requires a loopback IP or a private IP with require_trusted_proxy; configure TLS for other addresses")
	}
	return nil
}

// Run serves registered handlers in-process and proxies the remaining configured sites.
// Cancellation drains in-flight requests before returning.
func Run(ctx context.Context, c Config, apps map[string]http.Handler) error {
	g, err := newGateway(c, apps)
	if err != nil {
		return err
	}
	if err := validateListeners(c); err != nil {
		return err
	}
	limit := c.MaxConnections
	if limit == 0 {
		limit = 1024
	}
	if limit < 1 || limit > 1000000 {
		return errors.New("max_connections must be within 1..1000000")
	}
	var cert tls.Certificate
	if c.TLS != nil {
		cert, err = tls.LoadX509KeyPair(c.TLS.Cert, c.TLS.Key)
		if err != nil {
			return fmt.Errorf("load TLS certificate: %w", err)
		}
	}
	front, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return err
	}
	front = netutil.LimitListener(front, limit)
	defer front.Close()
	local, err := net.Listen("tcp", c.Admin)
	if err != nil {
		return err
	}
	local = netutil.LimitListener(local, 32)
	defer local.Close()
	admin := http.NewServeMux()
	admin.HandleFunc("GET /metrics", g.metrics)
	admin.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	serve := func(handler http.Handler) *http.Server {
		return &http.Server{Handler: handler, DisableGeneralOptionsHandler: true, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 35 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	}
	public, control := serve(g), serve(admin)
	done := make(chan error, 2)

	go func() {
		if c.TLS != nil {
			public.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
			done <- public.ServeTLS(front, "", "")
		} else {
			done <- public.Serve(front)
		}
	}()
	go func() { done <- control.Serve(local) }()
	log.Printf("gateway listening on %s; admin on %s; sites=%d", front.Addr(), local.Addr(), len(g.hosts))
	select {
	case <-ctx.Done():
	case err = <-done:
	}
	drain, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	return errors.Join(err, public.Shutdown(drain), control.Shutdown(drain))
}
