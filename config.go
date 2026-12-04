package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strings"
)

type Config struct {
	Listen  string   `json:"listen"`
	Admin   string   `json:"admin"`
	Trusted []string `json:"trusted_proxies"`
	Sites   []Site   `json:"sites"`
}

type Site struct {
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

func readConfig(file string) (Config, error) {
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

func (s Site) validate() (*url.URL, error) {
	if s.Host == "" || strings.ToLower(s.Host) != s.Host || strings.ContainsAny(s.Host, " /:@?#*") {
		return nil, errors.New("host must be a lowercase hostname")
	}
	u, err := url.Parse(s.Origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("origin must be an HTTP(S) origin without userinfo, path or query")
	}
	if s.Inflight < 1 || s.SiteRate < 1 || s.SiteBurst < 1 || s.PeerRate < 1 || s.PeerBurst < 1 || s.Clients < 1 || s.Body < 1 || s.Cost < 1 || s.Cost > s.PeerBurst {
		return nil, errors.New("invalid capacity, body or rate policy")
	}
	if s.Mode != "observe" && s.Mode != "enforce" {
		return nil, errors.New("client_mode must be observe or enforce")
	}
	for _, p := range s.Sensitive {
		if !strings.HasPrefix(p, "/") || path.Clean(p) != p {
			return nil, fmt.Errorf("invalid path prefix %q", p)
		}
	}
	return u, nil
}

func peerIP(raddr, header string, trusted []netip.Prefix) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(raddr)
	if err != nil {
		return netip.Addr{}, false
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	peer = peer.Unmap()
	for _, p := range trusted {
		if p.Contains(peer) {
			addr, err := netip.ParseAddr(header)
			if err != nil || addr.Zone() != "" {
				return netip.Addr{}, false
			}
			return addr.Unmap(), true
		}
	}
	return peer, true
}
