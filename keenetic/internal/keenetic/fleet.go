// fleet.go - many units in ONE process. One cycle reads the mesh report from
// the controller once and then polls every configured unit, producing one
// payload per unit; the caller pushes each under its own slug and token.
package keenetic

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/gnacho/netpulse-integrations/internal/backoff"
	"github.com/gnacho/netpulse-integrations/keenetic/internal/keeneticapi"
	"github.com/gnacho/netpulse-integrations/keenetic/internal/translate"
	"github.com/gnacho/netpulse/agent/probe"
)

// Unit is one KeeneticOS unit inside a fleet config: its NetPulse identity
// (slug + agent token) and, for a mesh member, the base MAC selector.
type Unit struct {
	// Slug of the registered external agent in NetPulse.
	Slug string
	// Agent token of that slug (secret; comes from the config file).
	Token string
	// MAC (base MAC, any case) selects the mesh member. Empty = the unit the
	// host points at (controller or a standalone router).
	MAC string
}

// Fleet polls all configured units of one Keenetic installation.
type Fleet struct {
	poller *Poller
	units  []Unit
	// TerminalBackoff paces the retries after the controller rejected the
	// credentials. The zero value uses the shared defaults (5 minutes
	// doubling up to 1 hour).
	TerminalBackoff backoff.Terminal
}

// NewFleet validates the units and returns a fleet poller.
func NewFleet(cfg Config, units []Unit) (*Fleet, error) {
	poller, err := New(cfg)
	if err != nil {
		return nil, err
	}
	if len(units) == 0 {
		return nil, errNoUnits
	}
	seen := map[string]bool{}
	for i := range units {
		u := units[i]
		u.Slug = strings.TrimSpace(u.Slug)
		u.Token = strings.TrimSpace(u.Token)
		u.MAC = strings.TrimSpace(u.MAC)
		if u.Slug == "" {
			return nil, errBadUnit{unit: i, why: "slug is required"}
		}
		if u.Token == "" {
			return nil, errBadUnit{unit: i, why: "token is required"}
		}
		if u.MAC != "" {
			normalized := translate.NormalizeMAC(u.MAC)
			if normalized == "" {
				return nil, errBadUnit{unit: i, why: "invalid MAC " + u.MAC}
			}
			u.MAC = normalized
		}
		if seen[u.Slug] {
			return nil, errBadUnit{unit: i, why: "duplicate slug " + u.Slug}
		}
		seen[u.Slug] = true
		units[i] = u
	}
	return &Fleet{poller: poller, units: units}, nil
}

type errBadUnit struct {
	unit int
	why  string
}

func (e errBadUnit) Error() string {
	return "unit " + strconv.Itoa(e.unit) + ": " + e.why
}

var errNoUnits = errFleet("at least one unit is required")

type errFleet string

func (e errFleet) Error() string { return string(e) }

// UnitResult is one unit's cycle outcome.
type UnitResult struct {
	Unit Unit
	Data *probe.PayloadData // nil when Err != nil
	Err  error
}

// PollAll polls every unit of the fleet for one cycle. The mesh report is
// read once from the configured host and shared; a member unit is then
// queried directly at the management address the report carries. Units fail
// independently: one unreachable extender does not affect the others.
func (f *Fleet) PollAll(ctx context.Context) []UnitResult {
	results := make([]UnitResult, 0, len(f.units))
	api, err := f.poller.client(f.poller.cfg.Host)
	if err != nil {
		for _, u := range f.units {
			results = append(results, UnitResult{Unit: u, Err: err})
		}
		return results
	}
	members, err := f.poller.fetchMembers(ctx, api)
	if err != nil {
		// Terminal (credential rejection): every unit fails this cycle
		// with the same error, and Run pauses the fleet.
		for _, u := range f.units {
			results = append(results, UnitResult{Unit: u, Err: err})
		}
		return results
	}
	// The controller's hotspot DB, read once per cycle: it is the source
	// of the mesh-wide wired-client topology (per-unit FDB).
	meshHotspot, hsErr := f.poller.meshHotspotDB(ctx, api)
	if hsErr != nil {
		// Terminal (credential rejection): every unit fails this cycle
		// with the same error, and Run pauses the fleet.
		for _, u := range f.units {
			results = append(results, UnitResult{Unit: u, Err: hsErr})
		}
		return results
	}
	for _, u := range f.units {
		// pollUnit picks the member's own RCI from the mesh report and
		// degrades to the controller's facts when the member does not
		// answer, so one unreachable extender does not affect the others.
		data, err := f.poller.pollUnit(ctx, api, u.MAC, members, meshHotspot)
		results = append(results, UnitResult{Unit: u, Data: data, Err: err})
	}
	return results
}

// PushFunc delivers one unit payload; the caller signs and sends it.
type PushFunc func(ctx context.Context, unit Unit, data *probe.PayloadData) error

// Run cycles PollAll at the interval until ctx is cancelled: poll all units,
// push each payload under its own slug. Collection and push failures are
// logged per unit and retried on the next cycle. A credential rejection by
// the controller pauses the whole fleet with TerminalBackoff (the shared
// rule: do not hammer the router's brute-force protection, but do not stop
// for good either, #102); a rejection by ONE member fails only that unit,
// which is then retried no sooner than memberAuthRetry later.
func (f *Fleet) Run(ctx context.Context, interval time.Duration, push PushFunc) error {
	if interval <= 0 {
		return errFleet("interval must be positive")
	}
	if push == nil {
		return errFleet("push is required")
	}
	retry := f.TerminalBackoff
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		rejected := false
		polled := false
		for _, res := range f.PollAll(ctx) {
			slug := res.Unit.Slug
			if res.Err != nil {
				var memberAuth *MemberAuthError
				if errors.As(res.Err, &memberAuth) {
					// REVIEW FIX (round 3): one member with its own stale
					// user list fails alone; the rest of the fleet keeps
					// reporting. (The plain %w wrap used to stop the whole
					// fleet - and with restart=always that meant a restart
					// loop hammering both routers.)
					if memberAuth.Cooldown {
						slog.Error("keenetic: poll failed", "slug", slug, "err", res.Err)
					} else {
						slog.Error("ALERT: keenetic credentials rejected by a mesh member; only this unit fails, the fleet keeps reporting",
							"slug", slug, "unit", memberAuth.MAC, "retry_at", memberAuth.RetryAt.Format(time.RFC3339), "err", memberAuth.Err)
					}
					continue
				}
				var auth *keeneticapi.AuthError
				if errors.As(res.Err, &auth) {
					// The controller's rejection fails every unit with the
					// same error: one ALERT for the cycle is enough.
					rejected = true
					break
				}
				slog.Error("keenetic: poll failed", "slug", slug, "err", res.Err)
				continue
			}
			polled = true
			if err := push(ctx, res.Unit, res.Data); err != nil {
				slog.Error("keenetic: push failed", "slug", slug, "err", err)
			} else {
				slog.Info("keenetic: pushed", "slug", slug)
			}
		}
		if rejected {
			delay := retry.Next()
			slog.Error("ALERT: keenetic credentials rejected by the controller; fleet paused, correct the password if this repeats",
				"retry_in", delay.String())
			if !backoff.Wait(ctx, delay) {
				return nil
			}
			ticker.Reset(interval)
			continue
		}
		if polled {
			retry.Reset()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
