package main

import (
	"context"
	"flag"
	"github.com/christopher47634/site-security-gateway/guard"
	"log"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	file := flag.String("config", "examples/sites.json", "JSON config file")
	flag.Parse()
	c, err := guard.ReadConfig(*file)
	if err == nil {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		err = guard.Run(ctx, c, nil)
	}
	if err != nil {
		log.Fatal(err)
	}
}
