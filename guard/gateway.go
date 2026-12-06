package guard

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
)

type siteHandler struct {
	cfg                                        Site
	limits                                     limiter
	next                                       http.Handler
	forwarded, limited, observed, busy, failed atomic.Uint64
}
type gateway struct {
	hosts     map[string]*siteHandler
	trusted   []netip.Prefix
	proxyOnly bool
}

func newGateway(c Config, apps map[string]http.Handler) (*gateway, error) {
	if len(c.Sites) == 0 {
		return nil, errors.New("at least one site required")
	}
	if c.ProxyOnly && len(c.Trusted) == 0 {
		return nil, errors.New("require_trusted_proxy needs at least one trusted prefix")
	}
	g := &gateway{proxyOnly: c.ProxyOnly, hosts: make(map[string]*siteHandler)}
	for _, cidr := range c.Trusted {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, err
		}
		if p.Bits() == 0 || p != p.Masked() || p.Addr().Is4In6() {
			return nil, fmt.Errorf("expected an explicit canonical proxy network, got %q", cidr)
		}
		g.trusted = append(g.trusted, p)
	}
	for _, s := range c.Sites {
		app, embedded := apps[s.Host]
		if embedded && app == nil {
			return nil, fmt.Errorf("nil handler for %q", s.Host)
		}
		u, err := s.validate(embedded)
		if err != nil {
			return nil, fmt.Errorf("site %q: %w", s.Host, err)
		}
		if g.hosts[s.Host] != nil {
			return nil, fmt.Errorf("duplicate site %q", s.Host)
		}
		h := &siteHandler{cfg: s, limits: limiter{slots: make(chan struct{}, s.Inflight), peers: make(map[netip.Addr]*list.Element)}}
		if embedded {
			h.next = app
		} else {
			h.next = h.makeProxy(u)
		}
		g.hosts[s.Host] = h
	}
	for host := range apps {
		if g.hosts[host] == nil {
			return nil, fmt.Errorf("handler %q has no security policy", host)
		}
	}
	return g, nil
}

type clientKey struct{}

// ClientIP returns the address established at the gateway trust boundary.
func ClientIP(ctx context.Context) (netip.Addr, bool) {
	ip, ok := ctx.Value(clientKey{}).(netip.Addr)
	return ip, ok
}

// Set identity after stripping inbound forwarding metadata. Call again after
// ReverseProxy processes hop-by-hop headers, since it discards forwarded fields.
func setIdentity(headers http.Header, ip netip.Addr, host string, secure bool) {
	for key := range headers {
		if strings.HasPrefix(strings.ToLower(key), "x-forwarded-") {
			headers.Del(key)
		}
	}
	headers.Del("Forwarded")
	headers.Set("X-Real-IP", ip.String())
	headers.Set("X-Forwarded-For", ip.String())
	headers.Set("X-Forwarded-Host", host)
	if secure {
		headers.Set("X-Forwarded-Proto", "https")
	}
}

func (h *siteHandler) makeProxy(u *url.URL) *httputil.ReverseProxy {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.MaxConnsPerHost = h.cfg.Inflight
	t.MaxIdleConnsPerHost = min(h.cfg.Inflight, 128)
	t.MaxResponseHeaderBytes = 64 << 10
	t.ResponseHeaderTimeout = 15 * time.Second
	return &httputil.ReverseProxy{Transport: t, Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(u)
		ip, _ := ClientIP(pr.In.Context())
		setIdentity(pr.Out.Header, ip, h.cfg.Host, pr.In.TLS != nil)
	}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
		h.failed.Add(1)
		http.Error(w, "origin unavailable", http.StatusBadGateway)
	}}
}

func reject(w http.ResponseWriter, code, waitSeconds int) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", strconv.Itoa(waitSeconds))
	http.Error(w, http.StatusText(code), code)
}

// policyPath accepts one unambiguous path for the policy and the application.
// A final slash is meaningful to the handler and equivalent for prefix budgets.
func policyPath(u *url.URL) (string, bool) {
	p := u.Path
	if p == "" && u.Host != "" && u.Opaque == "" {
		return "/", true
	}
	if !strings.HasPrefix(p, "/") || strings.ContainsRune(p, '\\') || strings.IndexFunc(p, unicode.IsControl) >= 0 {
		return "", false
	}
	clean := path.Clean(p)
	if p != clean && (clean == "/" || p != clean+"/") {
		return "", false
	}
	if strings.Contains(strings.ToLower(u.RawPath), "%2f") {
		return "", false
	}
	// A decoded percent followed by two hex digits can be interpreted again downstream.
	for i := 0; i+2 < len(p); i++ {
		if p[i] == '%' && isHexDigit(p[i+1]) && isHexDigit(p[i+2]) {
			return "", false
		}
	}
	return clean, true
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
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
	if len(h.cfg.Methods) > 0 && !slices.Contains(h.cfg.Methods, r.Method) {
		w.Header().Set("Allow", strings.Join(h.cfg.Methods, ", "))
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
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
	ip, status := g.clientIP(r.RemoteAddr, header)
	if status != 0 {
		http.Error(w, http.StatusText(status), status)
		return
	}
	cost := 1
	if len(h.cfg.Sensitive) > 0 {
		clean, ok := policyPath(r.URL)
		if !ok {
			http.Error(w, "invalid request path", http.StatusBadRequest)
			return
		}
		for _, p := range h.cfg.Sensitive {
			if p == "/" || clean == p || strings.HasPrefix(clean, p+"/") {
				cost = h.cfg.Cost
				break
			}
		}
	}
	result := h.limits.admit(&h.cfg, ip, cost)
	switch result {
	case siteBusy, tableFull:
		h.busy.Add(1)
		reject(w, 503, 1)
		return
	case clientBusy, longBusy:
		if h.cfg.Mode == "enforce" {
			h.limited.Add(1)
			rate := float64(h.cfg.PeerRate)
			if result == longBusy {
				rate = h.cfg.LongQuota.rate()
			}
			reject(w, 429, max(1, int(math.Ceil(float64(cost)/rate))))
			return
		}
		h.observed.Add(1)
	}
	defer func() { <-h.limits.slots }()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	h.forwarded.Add(1)
	request := r.Clone(context.WithValue(ctx, clientKey{}, ip))
	setIdentity(request.Header, ip, h.cfg.Host, r.TLS != nil)
	h.next.ServeHTTP(w, request)
}

func (g *gateway) metrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	for site, h := range g.hosts {
		for name, value := range map[string]uint64{"forwarded_total": h.forwarded.Load(), "client_limited_total": h.limited.Load(), "client_observed_total": h.observed.Load(), "overloaded_total": h.busy.Load(), "origin_errors_total": h.failed.Load(), "inflight": uint64(len(h.limits.slots))} {
			fmt.Fprintf(w, "gateway_%s{site=%s} %d\n", name, strconv.Quote(site), value)
		}
	}
}
