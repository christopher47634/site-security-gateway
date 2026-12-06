package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestQuotesRequireServiceCredential(t *testing.T) {
	key := strings.Repeat("a", 32)
	app := marketAPI(key)
	for _, tc := range []struct {
		header []string
		want   int
	}{
		{nil, 401}, {[]string{"Bearer wrong"}, 401}, {[]string{"Bearer " + key, "Bearer " + key}, 401}, {[]string{"Bearer " + key}, 200},
	} {
		r := httptest.NewRequest("GET", "/api/quotes", nil)
		r.Header["Authorization"] = tc.header
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		if w.Code != tc.want || w.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatal(w)
		}
	}
}
