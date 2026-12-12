package backoff

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestTerminalDoublesUpToMaxAndResets(t *testing.T) {
	b := Terminal{Initial: time.Minute, Max: 5 * time.Minute}
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute}
	for i, w := range want {
		if got := b.Next(); got != w {
			t.Fatalf("attempt %d: got %v, want %v", i, got, w)
		}
	}
	b.Reset()
	if got := b.Next(); got != time.Minute {
		t.Fatalf("after reset: got %v, want %v", got, time.Minute)
	}
}

func TestTerminalZeroValueUsesDefaults(t *testing.T) {
	var b Terminal
	if got := b.Next(); got != DefaultInitial {
		t.Fatalf("first pause %v, want %v", got, DefaultInitial)
	}
	for i := 0; i < 10; i++ {
		b.Next()
	}
	if got := b.Next(); got != DefaultMax {
		t.Fatalf("capped pause %v, want %v", got, DefaultMax)
	}
}

type terminalErr struct{ terminal bool }

func (e terminalErr) Error() string  { return "rejected" }
func (e terminalErr) Terminal() bool { return e.terminal }

func TestIsTerminal(t *testing.T) {
	for _, want := range []bool{true, false} {
		err := fmt.Errorf("show/version: %w", terminalErr{want})
		if got := IsTerminal(err); got != want {
			t.Fatalf("IsTerminal(%v) = %v, want %v", err, got, want)
		}
	}
	if !IsTerminal(terminalErr{true}) {
		t.Fatal("terminal error not detected")
	}
	if IsTerminal(terminalErr{false}) || IsTerminal(errors.New("timeout")) || IsTerminal(nil) {
		t.Fatal("non-terminal error detected as terminal")
	}
}

func TestWaitStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if Wait(ctx, time.Hour) {
		t.Fatal("Wait returned true after cancellation")
	}
	if !Wait(context.Background(), time.Millisecond) {
		t.Fatal("Wait returned false without cancellation")
	}
}
