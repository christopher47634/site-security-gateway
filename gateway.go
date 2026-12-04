package main

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type siteHandler struct {
	cfg                                        Site
	slots                                      chan struct{}
	limits                                     limiter
	proxy                                      *httputil.ReverseProxy
	forwarded, limited, observed, busy, failed atomic.Uint64
}
type gateway struct {
	hosts   map[string]*siteHandler
	trusted []netip.Prefix
}

func newGateway(c Config) (*gateway, error) {
	if len(c.Sites) == 0 {
		return nil, errors.New("at least one site required")
	}
	g := &gateway{hosts: make(map[string]*siteHandler)}
	for _, cidr := range c.Trusted {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, err
		}
		g.trusted = append(g.trusted, p)
	}
	for _, s := range c.Sites {
		u, err := s.validate()
		if err != nil {
			return nil, fmt.Errorf("site %q: %w", s.Host, err)
		}
		if g.hosts[s.Host] != nil {
			return nil, fmt.Errorf("duplicate site %q", s.Host)
		}
		h := &siteHandler{cfg: s, slots: make(chan struct{}, s.Inflight), limits: limiter{peers: make(map[netip.Addr]*list.Element)}}
		h.proxy = h.makeProxy(u)
		g.hosts[s.Host] = h
	}
	return g, nil
}

type clientKey struct{}

func (h *siteHandler) makeProxy(u *url.URL) *httputil.ReverseProxy {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.MaxConnsPerHost = h.cfg.Inflight
	t.MaxIdleConnsPerHost = min(h.cfg.Inflight, 128)
	t.ResponseHeaderTimeout = 15 * time.Second
	return &httputil.ReverseProxy{Transport: t, Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(u)
		ip := pr.In.Context().Value(clientKey{}).(netip.Addr).String()
		pr.Out.Header.Set("X-Real-IP", ip)
		pr.Out.Header.Set("X-Forwarded-For", ip)
		pr.Out.Header.Set("X-Forwarded-Host", h.cfg.Host)
		// The production edge must terminate HTTPS and redirect cleartext.
		// No scheme is asserted on behalf of a client.
	}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
		h.failed.Add(1)
		http.Error(w, "origin unavailable", http.StatusBadGateway)
	}}
}

func reject(w http.ResponseWriter, code int) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", "1")
	http.Error(w, http.StatusText(code), code)
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	h := g.hosts[strings.ToLower(host)]
	if h == nil {
		http.Error(w, "unknown site", 421)
		return
	}
	if r.Method == "CONNECT" || r.Method == "TRACE" || r.Header.Get("Upgrade") != "" {
		http.Error(w, "unsupported protocol or method", 400)
		return
	}
	if r.ContentLength < 0 {
		http.Error(w, "Content-Length required", 411)
		return
	}
	if r.ContentLength > h.cfg.Body {
		http.Error(w, "body too large", 413)
		return
	}
	header := ""
	if values := r.Header.Values("X-Real-IP"); len(values) == 1 {
		header = values[0]
	}
	ip, ok := peerIP(r.RemoteAddr, header, g.trusted)
	if !ok {
		http.Error(w, "invalid client address", 400)
		return
	}
	cost := 1
	clean := path.Clean(r.URL.Path)
	for _, p := range h.cfg.Sensitive {
		if p == "/" || clean == p || strings.HasPrefix(clean, p+"/") {
			cost = h.cfg.Cost
			break
		}
	}
	switch h.limits.admit(&h.cfg, ip, cost) {
	case siteBusy, tableFull:
		h.busy.Add(1)
		reject(w, 503)
		return
	case clientBusy:
		if h.cfg.Mode == "enforce" {
			h.limited.Add(1)
			reject(w, 429)
			return
		}
		h.observed.Add(1)
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		h.busy.Add(1)
		reject(w, 503)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	h.forwarded.Add(1)
	h.proxy.ServeHTTP(w, r.WithContext(context.WithValue(ctx, clientKey{}, ip)))
}

func (g *gateway) metrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	for site, h := range g.hosts {
		for name, value := range map[string]uint64{"forwarded_total": h.forwarded.Load(), "client_limited_total": h.limited.Load(), "client_observed_total": h.observed.Load(), "overloaded_total": h.busy.Load(), "origin_errors_total": h.failed.Load(), "inflight": uint64(len(h.slots))} {
			fmt.Fprintf(w, "gateway_%s{site=%s} %d\n", name, strconv.Quote(site), value)
		}
	}
}
