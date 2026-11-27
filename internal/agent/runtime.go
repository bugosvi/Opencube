package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/signals"
)

type Config struct {
	HubURL         string
	ClusterID      string
	AgentToken     string
	AgentID        string
	Version        string
	ServiceAccount string
	KubeAPIURL     string
	KubeBearerTok  string
	PrometheusURL  string
	MonitoringURL  string
	PollInterval   time.Duration
	HTTPClient     *http.Client
}

type Runtime struct {
	cfg      Config
	prom     *signals.PrometheusAdapter
	seenUIDs map[string]bool
}

func NewRuntime(cfg Config) *Runtime {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 15 * time.Second
	}
	if cfg.Version == "" {
		cfg.Version = "v0.1.0"
	}
	if cfg.AgentID == "" {
		cfg.AgentID = "agent-" + cfg.ClusterID
	}
	if cfg.ServiceAccount == "" {
		cfg.ServiceAccount = "system:serviceaccount:opencube-system:opencube-agent"
	}
	if cfg.KubeAPIURL == "" && os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		cfg.KubeAPIURL = fmt.Sprintf("https://%s:%s", os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT"))
		if rawTok, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token"); err == nil {
			cfg.KubeBearerTok = strings.TrimSpace(string(rawTok))
		}
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{
			Timeout: 12 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		}
	}
	return &Runtime{
		cfg:      cfg,
		prom:     signals.NewPrometheusAdapter(cfg.HTTPClient),
		seenUIDs: make(map[string]bool),
	}
}

// RunOnce executes a single observation + heartbeat cycle (read-only against cluster/Prometheus; reports to Hub).
func (rt *Runtime) RunOnce(ctx context.Context) error {
	k8sVer, nodeCount := rt.probeClusterMetadata(ctx)
	hb := domain.AgentStatus{
		AgentID:        rt.cfg.AgentID,
		ClusterID:      rt.cfg.ClusterID,
		Version:        rt.cfg.Version,
		ServiceAccount: rt.cfg.ServiceAccount,
		Status:         "healthy",
		K8sVersion:     k8sVer,
		NodeCount:      nodeCount,
		WatchedSignals: []string{"k8s-events", "prometheus-baseline"},
	}
	if err := rt.postHub(ctx, "/api/v1/agents/heartbeat", hb); err != nil {
		return fmt.Errorf("agent heartbeat failed: %w", err)
	}

	if rt.cfg.KubeAPIURL != "" {
		events, err := rt.fetchK8sWarningEvents(ctx)
		if err == nil {
			for _, ev := range events {
				_ = rt.postHub(ctx, "/api/v1/signals", map[string]any{
					"cluster_id": rt.cfg.ClusterID,
					"k8s_event":  ev,
				})
			}
		}
	}

	if rt.cfg.PrometheusURL != "" {
		polled, err := rt.prom.PollBaselineSignals(ctx, rt.cfg.ClusterID, "system:agent:"+rt.cfg.ClusterID, rt.cfg.PrometheusURL, rt.cfg.MonitoringURL)
		if err == nil {
			for _, sig := range polled {
				key := fmt.Sprintf("prom:%s:%s:%s", sig.Type, sig.Namespace, sig.ResourceName)
				if rt.seenUIDs[key] {
					continue
				}
				rt.seenUIDs[key] = true
				_ = rt.postHub(ctx, "/api/v1/signals", map[string]any{
					"cluster_id": rt.cfg.ClusterID,
					"signal":     sig,
				})
			}
		}
	}
	return nil
}

func (rt *Runtime) Run(ctx context.Context) error {
	if err := rt.RunOnce(ctx); err != nil {
		return err
	}
	ticker := time.NewTicker(rt.cfg.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			_ = rt.RunOnce(ctx)
		}
	}
}

func (rt *Runtime) probeClusterMetadata(ctx context.Context) (string, int) {
	if rt.cfg.KubeAPIURL == "" {
		return "v1.30+imported", 3
	}
	k8sVer := "v1.30"
	if body, err := rt.getKube(ctx, "/version"); err == nil {
		var v struct {
			GitVersion string `json:"gitVersion"`
		}
		if json.Unmarshal(body, &v) == nil && v.GitVersion != "" {
			k8sVer = v.GitVersion
		}
	}
	nodes := 1
	if body, err := rt.getKube(ctx, "/api/v1/nodes"); err == nil {
		var nl struct {
			Items []any `json:"items"`
		}
		if json.Unmarshal(body, &nl) == nil && len(nl.Items) > 0 {
			nodes = len(nl.Items)
		}
	}
	return k8sVer, nodes
}

func (rt *Runtime) fetchK8sWarningEvents(ctx context.Context) ([]signals.K8sRawEvent, error) {
	body, err := rt.getKube(ctx, "/api/v1/events")
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []struct {
			Metadata struct {
				UID       string `json:"uid"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
			InvolvedObject struct {
				Kind      string `json:"kind"`
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"involvedObject"`
			Reason  string `json:"reason"`
			Message string `json:"message"`
			Type    string `json:"type"`
			Count   int    `json:"count"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, err
	}
	var out []signals.K8sRawEvent
	for _, item := range list.Items {
		if item.Metadata.UID != "" && rt.seenUIDs[item.Metadata.UID] {
			continue
		}
		if item.Metadata.UID != "" {
			rt.seenUIDs[item.Metadata.UID] = true
		}
		ns := item.InvolvedObject.Namespace
		if ns == "" {
			ns = item.Metadata.Namespace
		}
		out = append(out, signals.K8sRawEvent{
			Reason:       item.Reason,
			Message:      item.Message,
			Type:         item.Type,
			Namespace:    ns,
			InvolvedKind: item.InvolvedObject.Kind,
			InvolvedName: item.InvolvedObject.Name,
			Count:        item.Count,
			Timestamp:    time.Now().UTC(),
		})
	}
	return out, nil
}

func (rt *Runtime) getKube(ctx context.Context, apiPath string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(rt.cfg.KubeAPIURL, "/")+apiPath, nil)
	if err != nil {
		return nil, err
	}
	if rt.cfg.KubeBearerTok != "" {
		req.Header.Set("Authorization", "Bearer "+rt.cfg.KubeBearerTok)
	}
	resp, err := rt.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("kube api %s: status %d", apiPath, resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

func (rt *Runtime) postHub(ctx context.Context, apiPath string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(rt.cfg.HubURL, "/")+apiPath, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+rt.cfg.AgentToken)
	resp, err := rt.cfg.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("hub %s status %d: %s", apiPath, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}
