package rke2

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Minimal read-only Kubernetes surface: the pusher speaks the kube API the
// same way the gfiber pusher speaks the vendor portal — plain HTTPS and
// hand-written decoders over small wire structs, no client-go dependency.
// The identity is a read-only ServiceAccount token re-read from disk on
// every request, so rotating the token file needs no restart.

// apiConfig configures one HTTPS JSON endpoint (kube-apiserver or kubelet).
type apiConfig struct {
	BaseURL   string
	TokenFile string // empty = no bearer (unauthenticated endpoints)
	CAFile    string // empty = system trust roots
	// ServerName overrides the TLS authority, used when dialing a
	// loopback address whose certificate is issued for the node name.
	ServerName string
	Timeout    time.Duration
}

type apiClient struct {
	cfg    apiConfig
	http   *http.Client
	caPEM  []byte
	loaded time.Time
	pool   *x509.CertPool
}

func newAPIClient(cfg apiConfig) (*apiClient, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 8 * time.Second
	}
	c := &apiClient{cfg: cfg, http: &http.Client{Timeout: cfg.Timeout}}
	if cfg.CAFile != "" {
		if err := c.loadCA(); err != nil {
			return nil, err
		}
	}
	c.refreshTransport()
	return c, nil
}

// loadCA (re)reads the CA file; the file is small and re-reading on
// rotation (mtime change) keeps cert renewals restart-free.
func (c *apiClient) loadCA() error {
	pem, err := os.ReadFile(c.cfg.CAFile)
	if err != nil {
		return fmt.Errorf("read CA file: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return fmt.Errorf("CA file %s contains no valid certificates", c.cfg.CAFile)
	}
	c.caPEM, c.pool, c.loaded = pem, roots, time.Now()
	return nil
}

func (c *apiClient) refreshTransport() {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.pool != nil {
		tc.RootCAs = c.pool
	}
	if c.cfg.ServerName != "" {
		tc.ServerName = c.cfg.ServerName
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tc
	c.http.Transport = tr
}

// getGET fetches path and decodes the JSON body into out.
func (c *apiClient) get(ctx context.Context, path string, out any) error {
	if c.cfg.CAFile != "" && time.Since(c.loaded) > time.Minute {
		if err := c.loadCA(); err != nil { // keep serving with the old pool
			c.loadCAFailed(err)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.cfg.BaseURL, "/")+path, nil)
	if err != nil {
		return err
	}
	if c.cfg.TokenFile != "" {
		b, err := os.ReadFile(c.cfg.TokenFile)
		if err != nil {
			return fmt.Errorf("read service account token: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(b)))
	}
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
	if err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("GET %s: HTTP %d: %s", path, res.StatusCode, truncate(string(body), 200))
	}
	return json.Unmarshal(body, out)
}

func (c *apiClient) loadCAFailed(err error) { _ = err }

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// --- wire types (only the fields the pusher decodes) ---

type podList struct {
	Items []podListItem `json:"items"`
}

type podListItem struct {
	Metadata struct {
		Name      string `json:"name"`
		UID       string `json:"uid"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Status struct {
		Phase string `json:"phase"`
	} `json:"status"`
}

type nodeObject struct {
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Status struct {
		NodeInfo struct {
			OSImage                 string `json:"osImage"`
			KernelVersion           string `json:"kernelVersion"`
			ContainerRuntimeVersion string `json:"containerRuntimeVersion"`
			KubeletVersion          string `json:"kubeletVersion"`
		} `json:"nodeInfo"`
		Capacity map[string]string `json:"capacity"`
	} `json:"status"`
}

// toWorkloads maps pod objects to the neutral items shape of
// gnacho/netpulse#2227: id = metadata.uid (a stable identity — never the
// list index), state folded to the blessed vocabulary. Anything the spec
// does not recognize renders as "unknown", never an error.
func (p podList) toWorkloads(parent string) *Workloads {
	w := &Workloads{Parent: parent, Items: make([]WorkloadItem, 0, len(p.Items))}
	for _, it := range p.Items {
		w.Items = append(w.Items, WorkloadItem{
			ID:    it.Metadata.UID,
			Name:  it.Metadata.Namespace + "/" + it.Metadata.Name,
			Kind:  "pod",
			State: podPhase(it.Status.Phase),
		})
	}
	return w
}

// podPhase maps a Kubernetes phase onto the blessed workloads vocabulary:
// running | pending | stopped | unknown. Succeeded and Failed pods are
// terminated workloads, i.e. "stopped"; an empty phase (object still being
// created) is honestly "unknown".
func podPhase(phase string) string {
	switch phase {
	case "Running":
		return "running"
	case "Pending":
		return "pending"
	case "Succeeded", "Failed":
		return "stopped"
	default:
		return "unknown"
	}
}
