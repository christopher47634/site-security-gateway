package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func run(c Config) error {
	g, err := newGateway(c)
	if err != nil {
		return err
	}
	adminAddr, _, err := net.SplitHostPort(c.Admin)
	if err != nil || !net.ParseIP(adminAddr).IsLoopback() {
		return errors.New("admin must bind to a loopback IP and port")
	}
	if c.Listen == "" {
		return errors.New("listen is required")
	}
	front, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return err
	}
	defer front.Close()
	local, err := net.Listen("tcp", c.Admin)
	if err != nil {
		return err
	}
	defer local.Close()
	admin := http.NewServeMux()
	admin.HandleFunc("GET /metrics", g.metrics)
	admin.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	serve := func(handler http.Handler) *http.Server {
		return &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 35 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	}
	public, control := serve(g), serve(admin)
	done := make(chan error, 2)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { done <- public.Serve(front) }()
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
func main() {
	file := flag.String("config", "examples/sites.json", "JSON config file")
	flag.Parse()
	c, err := readConfig(*file)
	if err == nil {
		err = run(c)
	}
	if err != nil {
		log.Fatal(err)
	}
}
