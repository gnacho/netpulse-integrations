package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gnacho/netpulse-integrations/asuswrt"
	"github.com/gnacho/netpulse-integrations/bbox"
	"github.com/gnacho/netpulse-integrations/fn"
	"github.com/gnacho/netpulse-integrations/internal/push"
	"github.com/gnacho/netpulse-integrations/internal/supervisor"
	"github.com/gnacho/netpulse-integrations/keenetic"
	"github.com/gnacho/netpulse-integrations/opnsense"
	"github.com/gnacho/netpulse-integrations/routeros"
	"github.com/gnacho/netpulse-integrations/unifi"
	"github.com/gnacho/netpulse/agent/probe"
)

var version = "dev"

type fileConfig struct {
	Server       string        `json:"server"`
	CAFile       string        `json:"ca_file,omitempty"`
	ServerFP     string        `json:"server_fp,omitempty"`
	Timeout      string        `json:"timeout,omitempty"`
	Integrations []integration `json:"integrations"`
}

type integration struct {
	Type         string `json:"type"`
	Slug         string `json:"slug"`
	Token        string `json:"token"`
	Version      string `json:"version,omitempty"`
	Interval     string `json:"interval,omitempty"`
	Host         string `json:"host"`
	User         string `json:"user,omitempty"`
	Password     string `json:"password"`
	Insecure     bool   `json:"insecure,omitempty"`
	Site         string `json:"site,omitempty"`
	WANInterface string `json:"wan_interface,omitempty"`
	// PingTarget is RouterOS-only: the address the pusher pings from the
	// router to measure WAN latency and packet loss. Empty disables it.
	PingTarget string `json:"ping_target,omitempty"`
	// APITLS is RouterOS-only. CACert and CertFP authenticate RouterOS
	// and OPNsense certificates; CertFP also pins the Keenetic unit
	// certificate (SPKI). Other vendors ignore them.
	APITLS bool   `json:"api_tls,omitempty"`
	CACert string `json:"ca_cert,omitempty"`
	CertFP string `json:"cert_fp,omitempty"`
	// Fn/Realtek switch settings. SSHHostFP pins the CLI host key; NoCLI
	// skips the CLI channel, which is where temperature and RAM come from.
	// cert_fp pins that vendor's web certificate (SPKI) too. Other vendors
	// ignore these.
	SSHHostFP string `json:"ssh_host_fp,omitempty"`
	NoCLI     bool   `json:"no_cli,omitempty"`
	// MAC is Keenetic-only: the base MAC of the mesh member this entry
	// reports. Empty means the entry reports the unit `host` points at.
	MAC string `json:"mac,omitempty"`
}

func main() {
	configPath := flag.String("config", os.Getenv("NETPULSE_INTEGRATIONS_CONFIG"), "path to the integrations JSON config")
	flag.Parse()
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if *configPath == "" {
		logger.Error("configuration path is required; set NETPULSE_INTEGRATIONS_CONFIG or use -config")
		os.Exit(2)
	}
	if err := run(*configPath, logger); err != nil {
		logger.Error("integrations supervisor stopped", "error", err)
		os.Exit(1)
	}
}

func run(path string, logger *slog.Logger) error {
	encoded, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read config: %w", err)
	}
	var cfg fileConfig
	if err := json.Unmarshal(encoded, &cfg); err != nil {
		return fmt.Errorf("parse config: %w", err)
	}
	if strings.TrimSpace(cfg.Server) == "" {
		return errors.New("server is required")
	}
	pushTimeout := 15 * time.Second
	if cfg.Timeout != "" {
		pushTimeout, err = time.ParseDuration(cfg.Timeout)
		if err != nil || pushTimeout <= 0 {
			return errors.New("timeout must be a positive Go duration")
		}
	}
	// The JSON field wins; NETPULSE_SERVER_FP lets container setups inject the
	// pin without rewriting the config file.
	serverFP := strings.TrimSpace(cfg.ServerFP)
	if serverFP == "" {
		serverFP = strings.TrimSpace(os.Getenv("NETPULSE_SERVER_FP"))
	}
	client, err := push.NewClient(cfg.Server, pushTimeout, cfg.CAFile, serverFP)
	if err != nil {
		return fmt.Errorf("server_fp or ca_file: %w", err)
	}
	pollers, err := buildPollers(cfg.Integrations, version, logger)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return supervisor.Run(ctx, client, pollers, logger)
}

func buildPollers(entries []integration, defaultVersion string, logger *slog.Logger) ([]supervisor.Poller, error) {
	pollers := make([]supervisor.Poller, 0, len(entries))
	seenSlugs := make(map[string]struct{}, len(entries))
	for i, entry := range entries {
		slug := strings.TrimSpace(entry.Slug)
		if slug == "" {
			return nil, fmt.Errorf("integration %d: slug is required", i)
		}
		if _, exists := seenSlugs[slug]; exists {
			return nil, fmt.Errorf("integration %d: duplicate slug %q", i, slug)
		}
		seenSlugs[slug] = struct{}{}
		interval := 60 * time.Second
		var err error
		if entry.Interval != "" {
			interval, err = time.ParseDuration(entry.Interval)
			if err != nil || interval < 10*time.Second || interval > 24*time.Hour || interval%time.Second != 0 {
				return nil, fmt.Errorf("integration %d: interval must be a whole-second duration between 10s and 24h", i)
			}
		}
		entryVersion := entry.Version
		if entryVersion == "" {
			entryVersion = defaultVersion
		}
		item := supervisor.Poller{Vendor: strings.ToLower(entry.Type), Slug: slug, Token: entry.Token,
			Version: entryVersion, Interval: interval}
		switch item.Vendor {
		case "bbox":
			poller, err := bbox.New(bbox.Config{Host: entry.Host, Password: entry.Password, Insecure: entry.Insecure}, logger)
			if err != nil {
				return nil, fmt.Errorf("integration %d (bbox): %w", i, err)
			}
			item.Collect = poller.Poll
			item.Close = poller.Close
		case "routeros":
			poller := routeros.New(routeros.Config{
				Host:       entry.Host,
				User:       entry.User,
				Password:   entry.Password,
				Insecure:   entry.Insecure,
				APITLS:     entry.APITLS,
				CACert:     entry.CACert,
				CertFP:     entry.CertFP,
				PingTarget: entry.PingTarget,
			}, logger)
			item.Collect = poller.Poll
			item.Background = poller.RunInternet
			item.Delivered = poller.Delivered
		case "opnsense":
			poller := opnsense.New(opnsense.Config{
				Host: entry.Host, APIKey: entry.User, APISecret: entry.Password,
				Insecure: entry.Insecure, CACert: entry.CACert, CertFP: entry.CertFP,
				WANInterface: entry.WANInterface,
			})
			item.Collect = poller.Poll
		case "unifi":
			poller := unifi.New(unifi.Config{Host: entry.Host, User: entry.User, Password: entry.Password, Site: entry.Site, Insecure: entry.Insecure})
			item.Collect = poller.Poll
		case "fn":
			poller := fn.New(fn.Config{
				Host:     entry.Host,
				User:     entry.User,
				Password: entry.Password,
				Insecure: entry.Insecure,
				CertFP:   entry.CertFP,
				HostFP:   entry.SSHHostFP,
				NoCLI:    entry.NoCLI,
			}, logger)
			item.Collect = poller.Poll
		case "keenetic":
			poller, err := keenetic.New(keenetic.Config{
				Host:        entry.Host,
				User:        entry.User,
				Password:    entry.Password,
				UnitMAC:     entry.MAC,
				InsecureTLS: entry.Insecure,
				CertFP:      entry.CertFP,
			})
			if err != nil {
				return nil, fmt.Errorf("integration %d (keenetic): %w", i, err)
			}
			item.Collect = poller.Poll
		case "asuswrt":
			collector := asuswrt.NewCollector(probe.ShellRunner{}, item.Slug, item.Version)
			item.Collect = collector.CollectData
		default:
			return nil, fmt.Errorf("integration %d: unsupported type %q", i, entry.Type)
		}
		pollers = append(pollers, item)
	}
	return pollers, nil
}
