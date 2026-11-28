package signals

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
)

type K8sRawEvent struct {
	Reason        string    `json:"reason"`
	Message       string    `json:"message"`
	Type          string    `json:"type"` // Warning, Normal
	Namespace     string    `json:"namespace"`
	InvolvedKind  string    `json:"involved_kind"`
	InvolvedName  string    `json:"involved_name"`
	ContainerName string    `json:"container_name,omitempty"`
	Count         int       `json:"count"`
	Timestamp     time.Time `json:"timestamp"`
}

// NormalizeK8sEvent converts Kubernetes Warning events into actionable OpenCube Signals.
func NormalizeK8sEvent(clusterID, actorID, monitoringBaseURL string, ev K8sRawEvent) (*domain.Signal, bool) {
	if strings.EqualFold(ev.Type, "Normal") {
		return nil, false
	}

	reason := strings.TrimSpace(ev.Reason)
	msgLower := strings.ToLower(ev.Message)

	var sigType string
	var sev domain.Severity

	switch {
	case strings.EqualFold(reason, "OOMKilling") || strings.EqualFold(reason, "OOMKilled") || strings.Contains(msgLower, "oomkilled"):
		sigType = "OOMKilled"
		sev = domain.SeverityHigh
	case strings.EqualFold(reason, "BackOff") || strings.EqualFold(reason, "CrashLoopBackOff") || strings.Contains(msgLower, "back-off restarting failed container"):
		sigType = "CrashLoopBackOff"
		sev = domain.SeverityCritical
	case strings.EqualFold(reason, "Unhealthy") && (strings.Contains(msgLower, "liveness") || strings.Contains(msgLower, "readiness") || strings.Contains(msgLower, "startup")):
		sigType = "ProbeUnhealthy"
		sev = domain.SeverityMedium
	case strings.EqualFold(reason, "Failed") && (strings.Contains(msgLower, "errimagepull") || strings.Contains(msgLower, "imagepullbackoff")):
		sigType = "ImagePullBackOff"
		sev = domain.SeverityHigh
	default:
		return nil, false
	}

	kind := ev.InvolvedKind
	name := ev.InvolvedName
	// Normalize pod name suffixes (e.g. checkout-api-6d8f9b7c4-x2k9p -> Deployment checkout-api)
	if strings.EqualFold(kind, "Pod") {
		if dep := inferDeploymentFromPodName(name); dep != "" {
			kind = "Deployment"
			name = dep
		}
	}
	if kind == "" {
		kind = "Deployment"
	}

	monURL := buildMonitoringDeepLink(monitoringBaseURL, clusterID, ev.Namespace, name)
	ts := ev.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	return &domain.Signal{
		ClusterID:     clusterID,
		Source:        "k8s-events",
		Type:          sigType,
		Severity:      sev,
		Namespace:     ev.Namespace,
		Kind:          kind,
		ResourceName:  name,
		ContainerName: ev.ContainerName,
		Message:       ev.Message,
		Metrics:       map[string]float64{"event_count": float64(maxInt(ev.Count, 1))},
		MonitoringURL: monURL,
		ActorID:       actorID,
		ObservedAt:    ts,
	}, true
}

type PrometheusAdapter struct {
	Client *http.Client
}

func NewPrometheusAdapter(client *http.Client) *PrometheusAdapter {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &PrometheusAdapter{Client: client}
}

type promQueryResponse struct {
	Status string `json:"status"`
	Data   struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Metric map[string]string `json:"metric"`
			Value  []any             `json:"value"`
		} `json:"result"`
	} `json:"data"`
}

// PollBaselineSignals queries an existing Prometheus endpoint for saturation and container restart signals.
func (p *PrometheusAdapter) PollBaselineSignals(ctx context.Context, clusterID, actorID, promBaseURL, monitoringBaseURL string) ([]domain.Signal, error) {
	if strings.TrimSpace(promBaseURL) == "" {
		return nil, nil
	}
	queries := []struct {
		expr      string
		sigType   string
		severity  domain.Severity
		metricKey string
		threshold float64
		summary   string
	}{
		{
			expr:      `sum by (namespace, pod, container) (rate(container_cpu_usage_seconds_total{container!=""}[5m])) / sum by (namespace, pod, container) (kube_pod_container_resource_limits{resource="cpu"})`,
			sigType:   "HighSaturation",
			severity:  domain.SeverityMedium,
			metricKey: "cpu_utilization_ratio",
			threshold: 0.85,
			summary:   "Prometheus baseline detected sustained CPU saturation above 85% of container limit",
		},
		{
			expr:      `sum by (namespace, pod, container) (increase(kube_pod_container_status_restarts_total[15m]))`,
			sigType:   "CrashLoopBackOff",
			severity:  domain.SeverityHigh,
			metricKey: "restarts_15m",
			threshold: 3,
			summary:   "Prometheus baseline detected repeated container restarts (>3 in 15m)",
		},
	}

	var out []domain.Signal
	for _, q := range queries {
		u, err := url.Parse(strings.TrimRight(promBaseURL, "/") + "/api/v1/query")
		if err != nil {
			return nil, err
		}
		vals := u.Query()
		vals.Set("query", q.expr)
		u.RawQuery = vals.Encode()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		resp, err := p.Client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("query prometheus: %w", err)
		}
		if resp.StatusCode != http.StatusOK {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			resp.Body.Close()
			return nil, fmt.Errorf("prometheus query returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
		}
		var pr promQueryResponse
		decErr := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&pr)
		resp.Body.Close()
		if decErr != nil {
			return nil, fmt.Errorf("decode prometheus response: %w", decErr)
		}
		if pr.Status != "success" {
			return nil, fmt.Errorf("prometheus query failed with status %q", pr.Status)
		}
		for _, sample := range pr.Data.Result {
			if len(sample.Value) < 2 {
				continue
			}
			valStr, _ := sample.Value[1].(string)
			val, err := strconv.ParseFloat(valStr, 64)
			if err != nil || val < q.threshold {
				continue
			}
			ns := sample.Metric["namespace"]
			if ns == "" {
				ns = "default"
			}
			dep := sample.Metric["deployment"]
			if dep == "" {
				dep = inferDeploymentFromPodName(sample.Metric["pod"])
			}
			if dep == "" {
				continue
			}
			out = append(out, domain.Signal{
				ClusterID:     clusterID,
				Source:        "prometheus",
				Type:          q.sigType,
				Severity:      q.severity,
				Namespace:     ns,
				Kind:          "Deployment",
				ResourceName:  dep,
				ContainerName: sample.Metric["container"],
				Message:       fmt.Sprintf("%s (%s=%.2f)", q.summary, q.metricKey, val),
				Metrics:       map[string]float64{q.metricKey: val},
				Labels:        sample.Metric,
				MonitoringURL: buildMonitoringDeepLink(monitoringBaseURL, clusterID, ns, dep),
				ActorID:       actorID,
				ObservedAt:    time.Now().UTC(),
			})
		}
	}
	return out, nil
}

func isLowerAlnum(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func inferDeploymentFromPodName(pod string) string {
	parts := strings.Split(pod, "-")
	if len(parts) >= 3 && len(parts[len(parts)-1]) == 5 && isLowerAlnum(parts[len(parts)-1]) &&
		len(parts[len(parts)-2]) >= 8 && len(parts[len(parts)-2]) <= 10 && isLowerAlnum(parts[len(parts)-2]) {
		return strings.Join(parts[:len(parts)-2], "-")
	}
	return pod
}

func buildMonitoringDeepLink(base, clusterID, ns, workload string) string {
	if strings.TrimSpace(base) == "" {
		return ""
	}
	return fmt.Sprintf("%s?var-cluster=%s&var-namespace=%s&var-workload=%s",
		strings.TrimRight(base, "/"),
		url.QueryEscape(clusterID),
		url.QueryEscape(ns),
		url.QueryEscape(workload),
	)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
