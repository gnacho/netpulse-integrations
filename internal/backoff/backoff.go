// Package backoff holds the retry rule the shared polling loops apply after a
// terminal poll failure.
//
// A terminal failure (rejected credentials, a rejected session) used to stop
// the poller for good. The process then exited 0, so a restart policy such as
// `on-failure` never brought it back, and a controller that was only briefly
// unavailable during a firmware update or a reboot left the integration down
// until somebody restarted it by hand (#102). The loops now pause instead and
// retry with an exponential backoff: a permanently wrong password still logs
// the ALERT on every attempt, and once the cap is reached the device sees one
// poll attempt an hour (about 24 a day) instead of one per cycle. That lowers
// the pressure on its brute-force protection; it does not guarantee a lockout
// can never trip, since one attempt can carry more than one login request
// (UniFi tries several login paths) and thresholds differ per device.
package backoff

import (
	"context"
	"errors"
	"time"
)

const (
	// DefaultInitial is the first pause after a terminal poll failure.
	DefaultInitial = 5 * time.Minute
	// DefaultMax caps the pause between two attempts.
	DefaultMax = time.Hour
)

// IsTerminal reports whether err carries the Terminal() marker the vendor
// clients put on rejected credentials.
func IsTerminal(err error) bool {
	var terminal interface{ Terminal() bool }
	return errors.As(err, &terminal) && terminal.Terminal()
}

// Terminal is the doubling pause between attempts after terminal failures.
// The zero value uses DefaultInitial and DefaultMax.
type Terminal struct {
	Initial time.Duration
	Max     time.Duration
	next    time.Duration
}

// Next returns the pause before the next attempt and doubles the one after
// it, up to Max.
func (b *Terminal) Next() time.Duration {
	initial, max := b.Initial, b.Max
	if initial <= 0 {
		initial = DefaultInitial
	}
	if max <= 0 {
		max = DefaultMax
	}
	if max < initial {
		max = initial
	}
	if b.next <= 0 {
		b.next = initial
	}
	delay := b.next
	if b.next < max {
		b.next *= 2
		if b.next > max {
			b.next = max
		}
	}
	return delay
}

// Reset starts the next series of failures from Initial again. Call it after
// a successful poll.
func (b *Terminal) Reset() { b.next = 0 }

// Wait sleeps for d or until ctx is done. It reports false when ctx ended
// first.
func Wait(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
