package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/signals"
)

const (
	defaultSeenTTL = 1 * time.Hour
	maxSeenEntries = 10000
	inClusterCA    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	inClusterToken = "/var/run/secrets/kubernetes.io/serviceaccount/token"
)

type Config struct {
	HubURL                string
	ClusterID             string
	AgentToken            string
	SPIFFESVIDFile        string
	SPIFFEEndpointSocket  string
	SPIFFEAudience        string
	TokenProvider         func(ctx context.Context) (string, error)
	AgentID               string
	Version               string
	ServiceAccount        string
	KubeAPIURL            string
	KubeBearerTok         string
	PrometheusURL         string
	MonitoringURL         string
	PollInterval          time.Duration
	InsecureSkipTLSVerify bool
	DisableTunnel         bool
	TunnelMaxBackoff      time.Duration
	TunnelIdleTimeout     time.Duration
	TunnelConcurrency     int
	HTTPClient            *http.Client
	KubeHTTPClient        *http.Client
}

type Runtime struct {
	cfg           Config
	hubClient     *http.Client
	kubeClient    *http.Client
	prom          *signals.PrometheusAdapter
	seenUIDs      map[string]time.Time
	kubeTokenFile string
	kubeTokenMu   sync.Mutex
	kubeTokenVal  string
	kubeTokenAt   time.Time
}

func NewRuntime(cfg Config) *Runtime {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 15 * time.Second
	}
	if cfg.Version == "" {
		cfg.Version = "v0.4.0"
	}
	if cfg.SPIFFEAudience == "" {
		cfg.SPIFFEAudience = "opencube-hub"
	}
	if cfg.AgentID == "" {
		cfg.AgentID = "agent-" + cfg.ClusterID
	}
	if cfg.ServiceAccount == "" {
		cfg.ServiceAccount = "system:serviceaccount:opencube-system:opencube-agent"
	}
	kubeTokenFile := ""
	if cfg.KubeAPIURL == "" && os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		cfg.KubeAPIURL = fmt.Sprintf("https://%s:%s", os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT"))
		kubeTokenFile = inClusterToken
		if rawTok, err := os.ReadFile(inClusterToken); err == nil {
			cfg.KubeBearerTok = strings.TrimSpace(string(rawTok))
		}
	}

	hubClient := cfg.HTTPClient
	if hubClient == nil {
		hubClient = buildStandardHTTPClient(cfg.InsecureSkipTLSVerify)
	}

	kubeClient := cfg.KubeHTTPClient
	if kubeClient == nil {
		if cfg.HTTPClient != nil {
			kubeClient = cfg.HTTPClient
		} else {
			kubeClient = buildKubeHTTPClient(cfg.InsecureSkipTLSVerify)
		}
	}

	return &Runtime{
		cfg:           cfg,
		hubClient:     hubClient,
		kubeClient:    kubeClient,
		prom:          signals.NewPrometheusAdapter(hubClient),
		seenUIDs:      make(map[string]time.Time),
		kubeTokenFile: kubeTokenFile,
		kubeTokenVal:  cfg.KubeBearerTok,
		kubeTokenAt:   time.Now(),
	}
}

func buildStandardHTTPClient(insecureSkipVerify bool) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if insecureSkipVerify {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return &http.Client{
		Timeout:   12 * time.Second,
		Transport: transport,
	}
}

func buildKubeHTTPClient(insecureSkipVerify bool) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecureSkipVerify,
	}
	if caPEM, err := os.ReadFile(inClusterCA); err == nil && len(caPEM) > 0 {
		pool, poolErr := x509.SystemCertPool()
		if poolErr != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if pool.AppendCertsFromPEM(caPEM) {
			tlsCfg.RootCAs = pool
		}
	}
	transport.TLSClientConfig = tlsCfg
	return &http.Client{
		Timeout:   12 * time.Second,
		Transport: transport,
	}
}

func (rt *Runtime) isSeen(key string, now time.Time) bool {
	if key == "" {
		return false
	}
	exp, ok := rt.seenUIDs[key]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(rt.seenUIDs, key)
		return false
	}
	return true
}

func (rt *Runtime) markSeen(key string, now time.Time) {
	if key == "" {
		return
	}
	// Evict expired entries first.
	for k, exp := range rt.seenUIDs {
		if now.After(exp) {
			delete(rt.seenUIDs, k)
		}
	}
	// If still at capacity, evict the oldest entries to bound memory.
	for len(rt.seenUIDs) >= maxSeenEntries {
		var oldestKey string
		var oldestExp time.Time
		first := true
		for k, exp := range rt.seenUIDs {
			if first || exp.Before(oldestExp) {
				oldestKey = k
				oldestExp = exp
				first = false
			}
		}
		if oldestKey == "" {
			break
		}
		delete(rt.seenUIDs, oldestKey)
	}
	rt.seenUIDs[key] = now.Add(defaultSeenTTL)
}

type fetchedK8sEvent struct {
	uid   string
	event signals.K8sRawEvent
}

// RunOnce executes a single observation + heartbeat cycle (read-only against cluster/Prometheus; reports to Hub).
func (rt *Runtime) RunOnce(ctx context.Context) error {
	now := time.Now().UTC()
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
		events, err := rt.fetchK8sWarningEvents(ctx, now)
		if err != nil {
			log.Printf("opencube-agent: fetch k8s events failed: %v", err)
		} else {
			for _, ev := range events {
				if err := rt.postHub(ctx, "/api/v1/signals", map[string]any{
					"cluster_id": rt.cfg.ClusterID,
					"k8s_event":  ev.event,
				}); err != nil {
					log.Printf("opencube-agent: post k8s event %s failed: %v", ev.uid, err)
					continue
				}
				rt.markSeen("k8s:"+ev.uid, now)
			}
		}
	}

	if rt.cfg.PrometheusURL != "" {
		polled, err := rt.prom.PollBaselineSignals(ctx, rt.cfg.ClusterID, "system:agent:"+rt.cfg.ClusterID, rt.cfg.PrometheusURL, rt.cfg.MonitoringURL)
		if err != nil {
			log.Printf("opencube-agent: poll prometheus signals failed: %v", err)
		} else {
			for _, sig := range polled {
				key := fmt.Sprintf("prom:%s:%s:%s", sig.Type, sig.Namespace, sig.ResourceName)
				if rt.isSeen(key, now) {
					continue
				}
				if err := rt.postHub(ctx, "/api/v1/signals", map[string]any{
					"cluster_id": rt.cfg.ClusterID,
					"signal":     sig,
				}); err != nil {
					log.Printf("opencube-agent: post prometheus signal %s failed: %v", key, err)
					continue
				}
				rt.markSeen(key, now)
			}
		}
	}
	return nil
}

func (rt *Runtime) Run(ctx context.Context) error {
	if err := rt.RunOnce(ctx); err != nil {
		return err
	}

	var tunnelWG sync.WaitGroup
	if !rt.cfg.DisableTunnel {
		tunnelWG.Add(1)
		go func() {
			defer tunnelWG.Done()
			rt.RunTunnel(ctx)
		}()
	}

	ticker := time.NewTicker(rt.cfg.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			tunnelWG.Wait()
			return nil
		case <-ticker.C:
			if err := rt.RunOnce(ctx); err != nil {
				log.Printf("opencube-agent: cycle error: %v", err)
			}
		}
	}
}

func (rt *Runtime) probeClusterMetadata(ctx context.Context) (string, int) {
	if rt.cfg.KubeAPIURL == "" {
		return "unknown", 0
	}
	k8sVer := "unknown"
	if body, err := rt.getKube(ctx, "/version"); err == nil {
		var v struct {
			GitVersion string `json:"gitVersion"`
		}
		if json.Unmarshal(body, &v) == nil && v.GitVersion != "" {
			k8sVer = v.GitVersion
		}
	}
	nodes := 0
	if body, err := rt.getKube(ctx, "/api/v1/nodes"); err == nil {
		var nl struct {
			Items []any `json:"items"`
		}
		if json.Unmarshal(body, &nl) == nil {
			nodes = len(nl.Items)
		}
	}
	return k8sVer, nodes
}

func (rt *Runtime) fetchK8sWarningEvents(ctx context.Context, now time.Time) ([]fetchedK8sEvent, error) {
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
	var out []fetchedK8sEvent
	for _, item := range list.Items {
		if item.Metadata.UID != "" && rt.isSeen("k8s:"+item.Metadata.UID, now) {
			continue
		}
		ns := item.InvolvedObject.Namespace
		if ns == "" {
			ns = item.Metadata.Namespace
		}
		out = append(out, fetchedK8sEvent{
			uid: item.Metadata.UID,
			event: signals.K8sRawEvent{
				Reason:       item.Reason,
				Message:      item.Message,
				Type:         item.Type,
				Namespace:    ns,
				InvolvedKind: item.InvolvedObject.Kind,
				InvolvedName: item.InvolvedObject.Name,
				Count:        item.Count,
				Timestamp:    now,
			},
		})
	}
	return out, nil
}

const kubeTokenReloadInterval = 30 * time.Second

// kubeBearerToken returns the current Kubernetes API bearer token, reloading the
// in-cluster projected ServiceAccount token file periodically so kubelet token rotation
// (~1h TTL) never breaks live polling or reverse-tunnel Explorer operations.
func (rt *Runtime) kubeBearerToken() string {
	if rt.kubeTokenFile == "" {
		return rt.cfg.KubeBearerTok
	}
	rt.kubeTokenMu.Lock()
	defer rt.kubeTokenMu.Unlock()
	if rt.kubeTokenVal == "" || time.Since(rt.kubeTokenAt) >= kubeTokenReloadInterval {
		if rawTok, err := os.ReadFile(rt.kubeTokenFile); err == nil {
			if trimmed := strings.TrimSpace(string(rawTok)); trimmed != "" {
				rt.kubeTokenVal = trimmed
			}
		}
		rt.kubeTokenAt = time.Now()
	}
	return rt.kubeTokenVal
}

func (rt *Runtime) getKube(ctx context.Context, apiPath string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(rt.cfg.KubeAPIURL, "/")+apiPath, nil)
	if err != nil {
		return nil, err
	}
	if tok := rt.kubeBearerToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := rt.kubeClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("kube api %s: status %d", apiPath, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
}

func (rt *Runtime) resolveBearerToken(ctx context.Context) (string, error) {
	if rt.cfg.TokenProvider != nil {
		tok, err := rt.cfg.TokenProvider(ctx)
		if err != nil {
			return "", fmt.Errorf("agent token provider: %w", err)
		}
		if tok = strings.TrimSpace(tok); tok != "" {
			return tok, nil
		}
	}
	if svidFile := strings.TrimSpace(rt.cfg.SPIFFESVIDFile); svidFile != "" {
		raw, err := os.ReadFile(svidFile)
		if err != nil {
			return "", fmt.Errorf("read spiffe jwt-svid file %q: %w", svidFile, err)
		}
		if tok := strings.TrimSpace(string(raw)); tok != "" {
			return tok, nil
		}
		return "", fmt.Errorf("spiffe jwt-svid file %q is empty", svidFile)
	}
	if sock := strings.TrimSpace(rt.cfg.SPIFFEEndpointSocket); sock != "" {
		tok, err := fetchSPIFFEJWTSVIDFromSocket(ctx, sock, rt.cfg.SPIFFEAudience)
		if err != nil {
			return "", err
		}
		return tok, nil
	}
	if tok := strings.TrimSpace(rt.cfg.AgentToken); tok != "" {
		return tok, nil
	}
	return "", errors.New("no agent credential configured (set --agent-token, --spiffe-svid-file, or SPIFFE_ENDPOINT_SOCKET)")
}

func fetchSPIFFEJWTSVIDFromSocket(ctx context.Context, rawSocket, audience string) (string, error) {
	sockPath := strings.TrimPrefix(strings.TrimSpace(rawSocket), "unix://")
	if sockPath == "" {
		return "", errors.New("empty SPIFFE_ENDPOINT_SOCKET path")
	}
	fi, err := os.Stat(sockPath)
	if err != nil {
		return "", fmt.Errorf("stat SPIFFE endpoint %q: %w", sockPath, err)
	}
	// Support projected/rotated JWT-SVID files if a regular file path is provided.
	if fi.Mode().IsRegular() {
		raw, err := os.ReadFile(sockPath)
		if err != nil {
			return "", fmt.Errorf("read SPIFFE JWT-SVID %q: %w", sockPath, err)
		}
		tok := strings.TrimSpace(string(raw))
		if tok == "" {
			return "", fmt.Errorf("SPIFFE JWT-SVID file %q is empty", sockPath)
		}
		return tok, nil
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	unixClient := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(dctx, "unix", sockPath)
			},
		},
	}
	endpoint := "http://spiffe-workload-api/jwt-svid?audience=" + url.QueryEscape(audience)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json, text/plain")
	resp, err := unixClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch SPIFFE JWT-SVID from socket %q: %w", sockPath, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", fmt.Errorf("read SPIFFE JWT-SVID response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("SPIFFE socket %q returned HTTP %d: %s", sockPath, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	trimmed := strings.TrimSpace(string(body))
	if strings.HasPrefix(trimmed, "{") {
		var parsed struct {
			Token string `json:"token"`
			SVID  string `json:"svid"`
		}
		if err := json.Unmarshal(body, &parsed); err == nil {
			if tok := strings.TrimSpace(parsed.Token); tok != "" {
				return tok, nil
			}
			if tok := strings.TrimSpace(parsed.SVID); tok != "" {
				return tok, nil
			}
		}
	}
	if trimmed == "" {
		return "", fmt.Errorf("empty JWT-SVID returned by SPIFFE socket %q", sockPath)
	}
	return trimmed, nil
}

func (rt *Runtime) postHub(ctx context.Context, apiPath string, payload any) error {
	bearer, err := rt.resolveBearerToken(ctx)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(rt.cfg.HubURL, "/")+apiPath, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := rt.hubClient.Do(req)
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
