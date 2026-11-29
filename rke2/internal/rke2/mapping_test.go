package rke2

import (
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
)

func loadFixturePods(t *testing.T, name string) podList {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var pl podList
	if err := json.Unmarshal(b, &pl); err != nil {
		t.Fatal(err)
	}
	return pl
}

// Stable identity law: items are keyed by metadata.uid, never by list
// index. Shuffling the fixture must produce the exact same ID set.
func TestWorkloadsStableUIDs(t *testing.T) {
	pl := loadFixturePods(t, "pods.json")
	if len(pl.Items) != 101 {
		t.Fatalf("fixture must carry the real 101-pod census, got %d", len(pl.Items))
	}
	w1 := pl.toWorkloads("legion")
	if w1.Parent != "legion" {
		t.Fatalf("parent: %q", w1.Parent)
	}
	seen := map[string]WorkloadItem{}
	for _, it := range w1.Items {
		if it.ID == "" {
			t.Fatalf("item %s has empty uid: %s/%s", it.Name, it.ID, it.Name)
		}
		seen[it.ID] = it
	}
	if len(seen) != 101 {
		t.Fatalf("uids must be unique, got %d of %d", len(seen), len(w1.Items))
	}
	// Shuffle and re-derive: identity must survive reordering.
	shuffled := podList{Items: make([]podListItem, len(pl.Items))}
	copy(shuffled.Items, pl.Items)
	rand.Shuffle(len(shuffled.Items), func(i, j int) {
		shuffled.Items[i], shuffled.Items[j] = shuffled.Items[j], shuffled.Items[i]
	})
	for _, it := range shuffled.toWorkloads("legion").Items {
		if _, ok := seen[it.ID]; !ok {
			t.Fatalf("shuffled list produced unknown id %s", it.ID)
		}
	}
	// Names carry the namespace (real cluster names, redaction-clean).
	for _, it := range w1.Items {
		if it.Name == "" {
			t.Fatal("every item must carry ns/name")
		}
	}
}

func TestPodPhaseMapping(t *testing.T) {
	for phase, want := range map[string]string{
		"Running":   "running",
		"Pending":   "pending",
		"Succeeded": "stopped",
		"Failed":    "stopped",
		"Weird":     "unknown",
		"":          "unknown",
	} {
		if got := podPhase(phase); got != want {
			t.Fatalf("phase %q: got %q want %q", phase, got, want)
		}
	}
	// The real fixture: 100 running + 1 Succeeded (a completed job).
	w := loadFixturePods(t, "pods.json").toWorkloads("legion")
	states := map[string]int{}
	for _, it := range w.Items {
		states[it.State]++
	}
	if states["running"] != 100 || states["stopped"] != 1 {
		t.Fatalf("state census wrong: %v", states)
	}
	for _, it := range w.Items {
		if it.Kind != "pod" {
			t.Fatalf("kind must be pod, got %q", it.Kind)
		}
	}
}

// kubelet /pods serves the same Pod objects: the fallback must decode to
// the same shape (and keep the Succeeded item present in the fixture).
func TestKubeletPodsDecode(t *testing.T) {
	w := loadFixturePods(t, "kubelet-pods.json").toWorkloads("legion")
	if len(w.Items) == 0 {
		t.Fatal("kubelet pods fixture decoded empty")
	}
	var stopped int
	for _, it := range w.Items {
		if it.State == "stopped" {
			stopped++
		}
	}
	if stopped != 1 {
		t.Fatalf("kubelet fixture must keep its one Succeeded pod, got %d", stopped)
	}
}

func TestReadModelSentinels(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := dir + "/" + name
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if got := readModel(write("junk", "System Product Name\n")); got != "" {
		t.Fatalf("generic SMBIOS placeholder must read as absence, got %q", got)
	}
	if got := readModel(write("real", "ASUS PRIME Z390-A\n")); got != "ASUS PRIME Z390-A" {
		t.Fatalf("real model must survive, got %q", got)
	}
	if got := readModel(dir + "/missing"); got != "" {
		t.Fatalf("missing DMI file must read as absence, got %q", got)
	}
}
