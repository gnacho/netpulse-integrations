package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gnacho/netpulse-integrations/internal/pusher"
	"github.com/gnacho/netpulse-integrations/rke2"
	"github.com/gnacho/netpulse/agent/probe"
)

var Version = "0.1.0"

func run(ctx context.Context) error {
	cfg, err := pusher.ConfigFromEnv("rke2-pusher", Version)
	if err != nil {
		return err
	}
	rcfg := rke2.Config{
		APIServer:  envOr("RKE2_API_SERVER", "https://127.0.0.1:6443"),
		TokenFile:  envOr("RKE2_TOKEN_FILE", "/etc/netpulse-rke2/token"),
		CAFile:     envOr("RKE2_CA_FILE", "/etc/netpulse-rke2/ca.crt"),
		Node:       envOr("RKE2_NODE", ""),
		Display:    envOr("RKE2_DISPLAY_NAME", ""),
		KubeletURL: envOr("RKE2_KUBELET_URL", "https://127.0.0.1:10250"),
	}
	// When dialing by loopback IP, pin the certificate authority to the node
	// name: RKE2 issues the API/kubelet serving certs with the node name in
	// the SANs, not 127.0.0.1 aliases an operator might pick.
	rcfg.TLSNode = rcfg.Node
	poller := rke2.New(rcfg)

	interval := cfg.Interval
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		data, wl, err := poller.Poll(ctx)
		if err != nil {
			slog.Error("rke2-pusher: collection failed", "err", err)
		} else {
			pl := probe.Payload{
				Router:   cfg.Slug,
				Ts:       time.Now().Unix(),
				Version:  cfg.Version,
				Kind:     "external",
				Interval: int(interval.Seconds()),
				Data:     *data,
			}
			body, err := rke2.MarshalWire(pl, wl)
			if err != nil {
				slog.Error("rke2-pusher: marshal failed", "err", err)
			} else if err := cfg.PushClient.SendBytes(ctx, cfg.Token, body); err != nil {
				slog.Error("rke2-pusher: push failed", "err", err)
			} else {
				n := 0
				if wl != nil {
					n = len(wl.Items)
				}
				slog.Info("rke2-pusher: pushed", "slug", cfg.Slug, "workloads", n)
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// envOr reads an env var with a default. "none" disables a defaulted
// setting (there is no way to distinguish unset from empty via the env).
func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if v == "none" {
			return ""
		}
		return v
	}
	return def
}

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		slog.Error("rke2-pusher: stopped", "err", err)
		os.Exit(1)
	}
}
