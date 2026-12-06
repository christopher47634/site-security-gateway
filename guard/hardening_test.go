package guard

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestListenerPolicy(t *testing.T) {
	for _, tc := range []struct {
		addr                  string
		tls, proxyOnly, valid bool
	}{
		{"127.0.0.1:9000", false, false, true}, {"[::1]:9000", false, false, true},
		{"0.0.0.0:9000", false, false, false}, {"10.0.0.5:9000", false, false, false},
		{"10.0.0.5:9000", false, true, true}, {"203.0.113.4:9000", false, true, false},
		{":9000", true, false, true},
	} {
		c := Config{Listen: tc.addr, Admin: "127.0.0.1:9001", ProxyOnly: tc.proxyOnly}
		if tc.tls {
			c.TLS = &TLSFiles{}
		}
		if err := validateListeners(c); (err == nil) != tc.valid {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

func TestPrivateIngress(t *testing.T) {
	s := testSite("")
	cfg := Config{Sites: []Site{s}, ProxyOnly: true, Trusted: []string{"192.0.2.8/32"}}
	calls := 0
	g, err := newGateway(cfg, map[string]http.Handler{s.Host: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		ip, ok := ClientIP(r.Context())
		if !ok || ip.String() != "198.51.100.8" {
			t.Error("wrong client identity")
		}
	})})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		peer, client string
		want         int
	}{
		{"192.0.2.8", "198.51.100.8", 200}, {"192.0.2.9", "198.51.100.8", 403}, {"192.0.2.8", "", 400},
	} {
		r := httptest.NewRequest("GET", "http://"+s.Host+"/", nil)
		r.RemoteAddr = tc.peer + ":3456"
		r.Header.Set("X-Real-IP", tc.client)
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatal(w)
		}
	}
	if calls != 1 {
		t.Fatal(calls)
	}
	for _, prefixes := range [][]string{nil, {"0.0.0.0/0"}, {"::/0"}, {"192.0.2.8/24"}} {
		cfg.Trusted = prefixes
		if _, err = newGateway(cfg, map[string]http.Handler{s.Host: http.NotFoundHandler()}); err == nil {
			t.Errorf("unexpectedly accepted %v", prefixes)
		}
	}
}

func TestOverloadPreservesQuota(t *testing.T) {
	s := testSite("")
	s.LongQuota = &Quota{Capacity: 10, RefillSeconds: 3600}
	s.SiteRate = 1
	s.SiteBurst = 1
	s.Inflight = 1
	s.Cost = 1
	g, err := newGateway(Config{Sites: []Site{s}}, map[string]http.Handler{s.Host: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})})
	if err != nil {
		t.Fatal(err)
	}
	h := g.hosts[s.Host]
	h.limits.slots <- struct{}{}
	if w := call(g, s.Host, "/"); w.Code != 503 {
		t.Fatal(w)
	}
	<-h.limits.slots
	if len(h.limits.peers) != 0 || !h.limits.site.last.IsZero() {
		t.Fatal("occupied slot changed accounting")
	}
	if w := call(g, s.Host, "/"); w.Code != 200 {
		t.Fatal(w)
	}
	entry := h.limits.order.Back().Value.(*client)
	before := *entry
	if w := call(g, s.Host, "/"); w.Code != 503 {
		t.Fatal(w)
	}
	if *entry != before {
		t.Fatal("site rejection changed client quota")
	}
	if got := h.limits.admit(&s, netip.MustParseAddr("198.51.100.2"), 1); got != siteBusy || len(h.limits.peers) != 1 {
		t.Fatal("site rejection registered a new client")
	}
}

func TestReclaimsReplenishedClient(t *testing.T) {
	s := testSite("http://localhost")
	s.Clients = 1
	s.PeerBurst = 100
	s.LongQuota = &Quota{Capacity: 1000, RefillSeconds: 1000}
	l := &rig(t, s).hosts[s.Host].limits
	if admitAndFinish(l, &s, netip.MustParseAddr("192.0.2.1"), 1) != allow {
		t.Fatal("first admission")
	}
	recent := time.Now().Add(-2 * time.Second)
	c := l.order.Back().Value.(*client)
	c.budget.last = recent
	c.long.last = recent
	if admitAndFinish(l, &s, netip.MustParseAddr("192.0.2.2"), 1) != allow || len(l.peers) != 1 {
		t.Fatal("fully replenished client held a slot")
	}
}

func TestPolicyPath(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"/", "/"}, {"/articles/", "/articles"}, {"/articles/a%20b", "/articles/a b"}, {"/articles/100%25", "/articles/100%"}, {"/history/图", "/history/图"},
		{"/articles//draft", ""}, {"/articles/./draft", ""}, {"/articles/a%2Fb", ""}, {"/articles/a%2520b", ""},
	} {
		u, err := url.ParseRequestURI(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		got, ok := policyPath(u)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("%q: %q %t", tc.raw, got, ok)
		}
	}
}

func TestUpstreamHeaderBudget(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/large" {
			w.Header().Set("X-Fixture", strings.Repeat("a", 70<<10))
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	s := testSite(origin.URL)
	g := rig(t, s)
	for _, tc := range []struct {
		path string
		want int
	}{{"/large", 502}, {"/small", 204}} {
		if w := call(g, s.Host, tc.path); w.Code != tc.want {
			t.Fatalf("%s returned %d", tc.path, w.Code)
		}
	}
}

func TestPathChecksBeforeDispatch(t *testing.T) {
	s := testSite("")
	calls := 0
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++ })
	g, err := newGateway(Config{Sites: []Site{s}}, map[string]http.Handler{s.Host: app})
	if err != nil {
		t.Fatal(err)
	}
	if w := call(g, s.Host, "/articles//draft"); w.Code != 400 || calls != 0 {
		t.Fatal(w)
	}
	if len(g.hosts[s.Host].limits.peers) != 0 {
		t.Fatal("invalid path consumed client state")
	}
	if w := call(g, s.Host, "/articles/draft"); w.Code != 200 || calls != 1 {
		t.Fatal(w)
	}
}
