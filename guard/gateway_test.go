package guard

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func testSite(origin string) Site {
	return Site{Host: "research.test", Origin: origin, Inflight: 8, SiteRate: 100, SiteBurst: 100, PeerRate: 1, PeerBurst: 4, Clients: 16, Body: 32, Sensitive: []string{"/api/search"}, Cost: 2, Mode: "enforce"}
}
func rig(t *testing.T, sites ...Site) *gateway {
	t.Helper()
	g, err := newGateway(Config{Sites: sites, Trusted: []string{"127.0.0.1/32"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return g
}
func call(g *gateway, host, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "http://"+host+path, nil)
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	return w
}
func TestPolicyIsolation(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "quotes") }))
	defer origin.Close()
	first := testSite(origin.URL)
	second := first
	second.Host = "studio.test"
	g := rig(t, first, second)
	for _, want := range []int{200, 200, 429} {
		w := call(g, first.Host, "/api/search/page")
		if w.Code != want {
			t.Fatalf("got %d want %d", w.Code, want)
		}
	}
	if w := call(g, second.Host, "/api/search"); w.Body.String() != "quotes" {
		t.Fatal(w)
	}
	if w := call(g, "unknown.test", "/"); w.Code != 421 {
		t.Fatal(w)
	}
}
func TestLimitsAndObserve(t *testing.T) {
	o := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer o.Close()
	s := testSite(o.URL)
	s.Mode = "observe"
	s.SiteRate = 1
	s.SiteBurst = 3
	g := rig(t, s)
	for _, want := range []int{200, 200, 200, 503} {
		if w := call(g, s.Host, "/api/search"); w.Code != want {
			t.Fatal(w)
		}
	}
	if g.hosts[s.Host].observed.Load() != 1 {
		t.Fatal("missing observation")
	}
}
func TestConcurrentSlowOrigin(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	o := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(entered); <-release }))
	defer o.Close()
	s := testSite(o.URL)
	s.Inflight = 1
	s.SiteBurst = 1024
	s.PeerBurst = 1024
	g := rig(t, s)
	first := make(chan int, 1)
	go func() { first <- call(g, s.Host, "/").Code }()
	defer func() {
		close(release)
		if <-first != 200 {
			t.Error("admitted request failed")
		}
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("origin not reached")
	}
	var wg sync.WaitGroup
	for range 256 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if w := call(g, s.Host, "/"); w.Code != 503 {
				t.Errorf("got %d", w.Code)
			}
		}()
	}
	wg.Wait()
	if n := g.hosts[s.Host].forwarded.Load(); n != 1 {
		t.Fatal(n)
	}
}

// Unit tests that only inspect accounting complete each admitted request immediately.
func admitAndFinish(l *limiter, s *Site, ip netip.Addr, cost int) decision {
	result := l.admit(s, ip, cost)
	if result == allow || ((result == clientBusy || result == longBusy) && s.Mode == "observe") {
		<-l.slots
	}
	return result
}

func TestBoundedClientsAndRefill(t *testing.T) {
	s := testSite("http://localhost")
	s.Clients = 1
	g := rig(t, s)
	l := &g.hosts[s.Host].limits
	for _, ip := range []string{"2001:db8::1", "2001:db8::2"} {
		if got := admitAndFinish(l, &s, netip.MustParseAddr(ip), 2); got != allow {
			t.Fatal(got)
		}
	}
	if got := admitAndFinish(l, &s, netip.MustParseAddr("2001:db8::3"), 1); got != clientBusy {
		t.Fatal(got)
	}
	other := netip.MustParseAddr("192.0.2.2")
	if got := admitAndFinish(l, &s, other, 1); got != tableFull {
		t.Fatal(got)
	}
	l.order.Back().Value.(*client).budget.last = time.Now().Add(-time.Minute)
	if got := admitAndFinish(l, &s, other, 1); got != allow || len(l.peers) != 1 {
		t.Fatal(got)
	}
	now := time.Now()
	b := bucket{}
	if !b.take(now, 2, 2, 2) || b.take(now, 2, 2, 1) || !b.take(now.Add(time.Second/2), 2, 2, 1) {
		t.Fatal("bad refill")
	}
}
func TestForwardingBoundary(t *testing.T) {
	o := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s|%s|%s", r.Header.Get("X-Real-IP"), r.Header.Get("X-Forwarded-For"), r.Header.Get("Forwarded"))
	}))
	defer o.Close()
	g := rig(t, testSite(o.URL))
	edge := httptest.NewServer(g)
	defer edge.Close()
	req, _ := http.NewRequest("GET", edge.URL, nil)
	req.Host = "research.test"
	req.Header.Set("X-Real-IP", "192.0.2.12")
	req.Header.Set("X-Forwarded-For", "bogus")
	req.Header.Set("Forwarded", "bogus")
	res, err := edge.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if string(b) != "192.0.2.12|192.0.2.12|" {
		t.Fatal(string(b))
	}
	req.Header.Add("X-Real-IP", "192.0.2.13")
	res, err = edge.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 400 {
		t.Fatal(res.Status)
	}
	req.RemoteAddr = "192.0.2.30:80"
	req.Header.Set("X-Real-IP", "192.0.2.12")
	w := httptest.NewRecorder()
	g.ServeHTTP(w, req)
	if !strings.HasPrefix(w.Body.String(), "192.0.2.30|192.0.2.30|") {
		t.Fatal(w.Body.String())
	}
}
func TestRejectBeforeOrigin(t *testing.T) {
	s := testSite("http://127.0.0.1:1")
	g := rig(t, s)
	for _, tc := range []struct {
		size int64
		want int
	}{{33, 413}, {-1, 411}} {
		r := httptest.NewRequest("POST", "http://research.test/upload", strings.NewReader("data"))
		r.ContentLength = tc.size
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatal(w)
		}
	}
	if w := call(g, s.Host, "/"); w.Code != 502 {
		t.Fatal(w)
	}
	if g.hosts[s.Host].failed.Load() != 1 {
		t.Fatal("missing origin error")
	}
}

func TestThrottledClientPreservesSiteBudget(t *testing.T) {
	s := testSite("http://localhost")
	s.SiteBurst = 2
	s.SiteRate = 1
	s.PeerBurst = 1
	s.Cost = 1
	l := &rig(t, s).hosts[s.Host].limits
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("192.0.2.2")
	if admitAndFinish(l, &s, a, 1) != allow || admitAndFinish(l, &s, a, 1) != clientBusy || admitAndFinish(l, &s, b, 1) != allow {
		t.Fatal("a rejected client used the shared site budget")
	}
}

// A bounded local benchmark. Both hops use loopback and the response is checked.
func BenchmarkLocalProxy(b *testing.B) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer origin.Close()
	s := testSite(origin.URL)
	s.Inflight = 256
	s.SiteBurst = b.N + 1
	s.PeerBurst = b.N + 1
	g, err := newGateway(Config{Sites: []Site{s}}, nil)
	if err != nil {
		b.Fatal(err)
	}
	edge := httptest.NewServer(g)
	defer edge.Close()
	b.SetParallelism(4)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req, err := http.NewRequest("GET", edge.URL+"/quote", nil)
			if err != nil {
				b.Error(err)
				return
			}
			req.Host = s.Host
			res, err := edge.Client().Do(req)
			if err != nil {
				b.Error(err)
				return
			}
			body, err := io.ReadAll(res.Body)
			res.Body.Close()
			if err != nil || res.StatusCode != 200 || string(body) != "ok" {
				b.Errorf("bad response: %d %q %v", res.StatusCode, body, err)
				return
			}
		}
	})
}

func TestEmbeddedTrustBoundary(t *testing.T) {
	site := testSite("")
	site.Methods = []string{"GET"}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, ok := ClientIP(r.Context())
		if !ok || ip.String() != "192.0.2.1" || r.Header.Get("X-Forwarded-For") != ip.String() || r.Header.Get("X-Forwarded-Port") != "" || r.Header.Get("Forwarded") != "" {
			t.Error("inconsistent embedded client identity")
		}
		fmt.Fprint(w, "embedded")
	})
	g, err := newGateway(Config{Sites: []Site{site}}, map[string]http.Handler{site.Host: handler})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method string
		want   int
	}{{"GET", 200}, {"POST", 405}} {
		r := httptest.NewRequest(tc.method, "http://research.test/", nil)
		r.Header.Set("X-Forwarded-Port", "1234")
		r.Header.Set("X-Forwarded-For", "untrusted")
		r.Header.Set("Forwarded", "untrusted")
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatal(w)
		}
	}
}
func TestEmbeddedConfigFailsClosed(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	for _, tc := range []struct {
		s    Site
		apps map[string]http.Handler
	}{
		{testSite(""), nil}, {testSite("http://localhost"), map[string]http.Handler{"research.test": h}}, {testSite("http://localhost"), map[string]http.Handler{"other.test": h}},
		{testSite(""), map[string]http.Handler{"research.test": nil}},
	} {
		if _, err := newGateway(Config{Sites: []Site{tc.s}}, tc.apps); err == nil {
			t.Fatal("expected startup rejection")
		}
	}
}
func TestSustainedClientQuota(t *testing.T) {
	s := testSite("")
	s.PeerBurst = 50
	s.LongQuota = &Quota{Capacity: 4, RefillSeconds: 3600}
	s.Clients = 1
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	g, err := newGateway(Config{Sites: []Site{s}}, map[string]http.Handler{s.Host: app})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{200, 200, 429} {
		w := call(g, s.Host, "/api/search")
		if w.Code != want {
			t.Fatal(w)
		}
		if want == 429 && w.Header().Get("Retry-After") != "1800" {
			t.Fatal(w.Header())
		}
	}
	l := &g.hosts[s.Host].limits
	prev := l.order.Back().Value.(*client)
	prev.budget.last = time.Now().Add(-time.Minute)
	if admitAndFinish(l, &s, netip.MustParseAddr("192.0.2.22"), 1) != tableFull {
		t.Fatal("long quota evicted early")
	}
	prev.long.last = time.Now().Add(-time.Hour)
	if w := call(g, s.Host, "/api/search"); w.Code != 200 {
		t.Fatal(w)
	}
}
