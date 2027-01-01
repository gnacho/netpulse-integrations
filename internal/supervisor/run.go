package supervisor

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/gnacho/netpulse-integrations/internal/backoff"
	"github.com/gnacho/netpulse-integrations/internal/push"
	"github.com/gnacho/netpulse/agent/probe"
)

type Poller struct {
	Vendor   string
	Slug     string
	Token    string
	Version  string
	Interval time.Duration
	Collect  func(context.Context) (*probe.PayloadData, error)
	Close    func(context.Context) error
	// Background, when set, runs next to the poll loop until ctx ends.
	Background func(context.Context)
	// Delivered, when set, gets what an accepted push sent and the answer.
	Delivered func(sent *probe.PayloadData, answer []byte)
	// TerminalBackoff paces the retries after a terminal poll failure. The
	// zero value uses the package defaults (5 minutes doubling up to 1 hour).
	TerminalBackoff backoff.Terminal
}

func Run(ctx context.Context, client *push.Client, pollers []Poller, logger *slog.Logger) error {
	if len(pollers) == 0 {
		return fmt.Errorf("no integrations are configured")
	}
	if logger == nil {
		logger = slog.Default()
	}
	seen := make(map[string]bool, len(pollers))
	for _, p := range pollers {
		if p.Vendor == "" || p.Slug == "" || p.Token == "" || p.Interval < 10*time.Second || p.Interval%time.Second != 0 || p.Collect == nil {
			return fmt.Errorf("invalid configuration for poller %q", p.Slug)
		}
		if seen[p.Slug] {
			return fmt.Errorf("duplicate integration slug %q: two pollers would push as the same router", p.Slug)
		}
		seen[p.Slug] = true
	}
	var wg sync.WaitGroup
	for _, configured := range pollers {
		p := configured
		wg.Add(1)
		go func() {
			defer wg.Done()
			runPoller(ctx, client, p, logger)
		}()
		if p.Background != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				p.Background(ctx)
			}()
		}
	}
	<-ctx.Done()
	for _, p := range pollers {
		if p.Close != nil {
			closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			if err := p.Close(closeCtx); err != nil {
				logger.Warn("integration shutdown failed", "vendor", p.Vendor, "slug", p.Slug, "error", err)
			}
			cancel()
		}
	}
	wg.Wait()
	return nil
}

func runPoller(ctx context.Context, client *push.Client, p Poller, logger *slog.Logger) {
	logger.Info("integration started", "vendor", p.Vendor, "slug", p.Slug, "interval", p.Interval.String())
	retry := p.TerminalBackoff
	next := time.Now()
	for {
		if ctx.Err() != nil {
			return
		}
		next = next.Add(p.Interval)
		pollCtx, cancel := context.WithTimeout(ctx, p.Interval)
		data, err := p.Collect(pollCtx)
		cancel()
		if err != nil {
			// A terminal failure pauses this poller only, with an
			// exponential backoff, instead of disabling it until a restart:
			// a console that is updating or rebooting can reject or drop a
			// login for a few minutes (#102).
			if backoff.IsTerminal(err) {
				delay := retry.Next()
				logger.Error("ALERT: integration paused after terminal poll failure; correct credentials if this repeats",
					"vendor", p.Vendor, "slug", p.Slug, "retry_in", delay.String(), "error", err)
				if !backoff.Wait(ctx, delay) {
					return
				}
				next = time.Now()
				continue
			}
			logger.Warn("integration poll failed", "vendor", p.Vendor, "slug", p.Slug, "error", err)
		} else if data == nil {
			logger.Warn("integration returned no data", "vendor", p.Vendor, "slug", p.Slug)
		} else {
			retry.Reset()
			payload := probe.Payload{
				Router: p.Slug, Ts: time.Now().Unix(), Version: p.Version,
				Kind: "external", Interval: int(p.Interval.Seconds()), Data: *data,
			}
			pushCtx, pushCancel := context.WithTimeout(ctx, 15*time.Second)
			answer, err := client.Exchange(pushCtx, p.Token, payload)
			pushCancel()
			if err != nil {
				logger.Warn("integration push failed", "vendor", p.Vendor, "slug", p.Slug, "error", err)
			} else {
				logger.Info("integration pushed", "vendor", p.Vendor, "slug", p.Slug)
				if p.Delivered != nil {
					p.Delivered(&payload.Data, answer)
				}
			}
		}
		if wait := time.Until(next); wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		} else {
			next = time.Now()
		}
	}
}
