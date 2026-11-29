// Command livedump performs one read-only poll of a Deco mesh using the
// exact same code path as the published agent and prints the resulting
// probe.PayloadData as JSON, for cross-checking against NetPulse.
//
// Usage:
//
//	DECO_HOST=192.168.1.15 DECO_PASSWORD=... go run ./tmp-livedump
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"log/slog"
	"os"
	"time"

	deco "github.com/gnacho/netpulse-integrations/deco"
)

func main() {
	log.SetFlags(0)
	host := os.Getenv("DECO_HOST")
	if host == "" {
		host = "192.168.1.15"
	}
	password := os.Getenv("DECO_PASSWORD")
	if password == "" {
		log.Fatal("DECO_PASSWORD is required")
	}

	p := deco.New(deco.Config{
		Host:     host,
		Password: password,
		Insecure: true,
		Timeout:  20 * time.Second,
	}, slog.New(slog.NewTextHandler(os.Stderr, nil)))

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	payload, err := p.Poll(ctx)
	if err != nil {
		log.Fatalf("poll failed: %v", err)
	}

	out, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		log.Fatalf("marshal: %v", err)
	}
	fmt.Fprintln(os.Stdout, string(out))
}
