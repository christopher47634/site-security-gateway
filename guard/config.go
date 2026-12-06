package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
)

type TLSFiles struct {
	Cert string `json:"cert_file"`
	Key  string `json:"key_file"`
}

type Config struct {
	TLS            *TLSFiles `json:"tls,omitempty"`
	MaxConnections int       `json:"max_connections,omitempty"`
	Listen         string    `json:"listen"`
	Admin          string    `json:"admin"`
	ProxyOnly      bool      `json:"require_trusted_proxy,omitempty"`
	Trusted        []string  `json:"trusted_proxies"`
	Sites          []Site    `json:"sites"`
}

type Quota struct {
	Capacity      int `json:"capacity"`
	RefillSeconds int `json:"refill_seconds"`
}

func (q Quota) rate() float64 { return float64(q.Capacity) / float64(q.RefillSeconds) }

type Site struct {
	LongQuota *Quota   `json:"client_long_quota,omitempty"`
	Methods   []string `json:"allowed_methods,omitempty"`
	Host      string   `json:"host"`
	Origin    string   `json:"origin"`
	Inflight  int      `json:"max_inflight"`
	SiteRate  int      `json:"site_rps"`
	SiteBurst int      `json:"site_burst"`
	PeerRate  int      `json:"client_rps"`
	PeerBurst int      `json:"client_burst"`
	Clients   int      `json:"max_clients"`
	Body      int64    `json:"max_body_bytes"`
	Sensitive []string `json:"sensitive_paths"`
	Cost      int      `json:"sensitive_cost"`
	Mode      string   `json:"client_mode"`
}

func ReadConfig(file string) (Config, error) {
	var c Config
	f, err := os.Open(file)
	if err != nil {
		return c, err
	}
	defer f.Close()
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if err = d.Decode(&c); err != nil {
		return c, err
	}
	if d.Decode(new(any)) != io.EOF {
		return c, errors.New("unexpected trailing config")
	}
	return c, nil
}

func (s Site) validate(embedded bool) (*url.URL, error) {
	if s.Host == "" || strings.ToLower(s.Host) != s.Host || strings.ContainsAny(s.Host, " /:@?#*") {
		return nil, errors.New("host must be a lowercase hostname")
	}
	u, err := url.Parse(s.Origin)
	if embedded && s.Origin != "" {
		return nil, errors.New("embedded site must omit origin")
	}
	if !embedded && (err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/")) {
		return nil, errors.New("origin must be an HTTP(S) origin without userinfo, path or query")
	}
	if s.Inflight < 1 || s.SiteRate < 1 || s.SiteBurst < 1 || s.PeerRate < 1 || s.PeerBurst < 1 || s.Clients < 1 || s.Body < 1 || s.Cost < 1 || s.Cost > s.PeerBurst {
		return nil, errors.New("invalid capacity, body or rate policy")
	}
	if s.Mode != "observe" && s.Mode != "enforce" {
		return nil, errors.New("client_mode must be observe or enforce")
	}
	if q := s.LongQuota; q != nil && (q.Capacity < s.Cost || q.RefillSeconds < 1 || q.RefillSeconds > 31*24*3600) {
		return nil, errors.New("long quota must cover the maximum request cost and refill in 1s..31d")
	}
	for _, method := range s.Methods {
		switch method {
		case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		default:
			return nil, fmt.Errorf("unsupported allowed method %q", method)
		}
	}
	for _, p := range s.Sensitive {
		if clean, ok := policyPath(&url.URL{Path: p}); !ok || clean != p {
			return nil, fmt.Errorf("invalid path prefix %q", p)
		}
	}
	return u, nil
}

func (g *gateway) clientIP(raddr, header string) (netip.Addr, int) {
	host, _, err := net.SplitHostPort(raddr)
	if err != nil {
		return netip.Addr{}, 400
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, 400
	}
	peer = peer.Unmap()
	for _, p := range g.trusted {
		if p.Contains(peer) {
			addr, err := netip.ParseAddr(header)
			if err != nil || addr.Zone() != "" {
				return netip.Addr{}, 400
			}
			return addr.Unmap(), 0
		}
	}
	if g.proxyOnly {
		return netip.Addr{}, 403
	}
	return peer, 0
}
