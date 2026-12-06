// Example internal service with a single, guarded HTTP entry point.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/christopher47634/site-security-gateway/guard"
)

func marketAPI(key string) http.Handler {
	digest := sha256.Sum256([]byte("Bearer " + key))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/quotes", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		given := sha256.Sum256([]byte(r.Header.Get("Authorization")))
		if len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare(digest[:], given[:]) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "authentication required", 401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintln(w, `{"symbol":"DEMO","price":100,"source":"fixture"}`)
	})
	return mux
}

func main() {
	file := flag.String("config", "sites.json", "site policy")
	flag.Parse()
	c, err := guard.ReadConfig(*file)
	if err != nil {
		log.Fatal(err)
	}
	key := os.Getenv("MARKET_API_KEY")
	if len(key) < 32 {
		log.Fatal("set MARKET_API_KEY to a random service credential of at least 32 bytes")
	}
	if len(c.Sites) != 1 {
		log.Fatal("expected exactly one site for this service")
	}
	listenHost, _, err := net.SplitHostPort(c.Listen)
	if err != nil || (c.TLS == nil && !net.ParseIP(listenHost).IsLoopback()) {
		log.Fatal("use TLS for a non-loopback listener")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := guard.Run(ctx, c, map[string]http.Handler{c.Sites[0].Host: marketAPI(key)}); err != nil {
		log.Fatal(err)
	}
}
