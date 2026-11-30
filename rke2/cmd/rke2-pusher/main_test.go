package main

import "testing"

func TestEnvOrK8sPrefersNewName(t *testing.T) {
	t.Setenv("K8S_NODE", "fresh")
	t.Setenv("RKE2_NODE", "legacy")
	if got := envOr("K8S_NODE", "RKE2_NODE", ""); got != "fresh" {
		t.Fatalf("new name must win: %q", got)
	}
}

func TestEnvOrK8sLegacyFallback(t *testing.T) {
	t.Setenv("RKE2_NODE", "legacy")
	t.Setenv("K8S_NODE", "")
	if got := envOr("K8S_NODE", "RKE2_NODE", ""); got != "legacy" {
		t.Fatalf("legacy spelling must keep working: %q", got)
	}
}

func TestEnvOrK8sDefaultAndNone(t *testing.T) {
	t.Setenv("K8S_NODE", "")
	t.Setenv("RKE2_NODE", "")
	if got := envOr("K8S_NODE", "RKE2_NODE", "fallback"); got != "fallback" {
		t.Fatalf("default broken: %q", got)
	}
	t.Setenv("K8S_DISPLAY_NAME", "none")
	if got := envOr("K8S_DISPLAY_NAME", "RKE2_DISPLAY_NAME", "x"); got != "" {
		t.Fatalf(`"none" must disable: %q`, got)
	}
}
