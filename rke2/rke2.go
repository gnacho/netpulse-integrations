// Package rke2 exposes the RKE2 node poller to the shared integrations
// supervisor while keeping the protocol implementation private, following
// the gfiber package shape.
package rke2

import (
	"log/slog"

	internal "github.com/gnacho/netpulse-integrations/rke2/internal/rke2"
)

type Config = internal.Config
type Poller = internal.Poller
type Workloads = internal.Workloads
type WorkloadItem = internal.WorkloadItem

var New = internal.New
var MarshalWire = internal.MarshalWire

func NewPoller(cfg Config, loggers ...*slog.Logger) *Poller { return internal.New(cfg, loggers...) }
