package signals

import (
	"fmt"
	"strings"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
)

type OTelRecord struct {
	Name               string             `json:"name,omitempty"`
	SignalType         string             `json:"signal_type,omitempty"`
	SeverityText       string             `json:"severity_text,omitempty"`
	Body               string             `json:"body,omitempty"`
	Value              *float64           `json:"value,omitempty"`
	ResourceAttributes map[string]string  `json:"resource_attributes,omitempty"`
	Attributes         map[string]string  `json:"attributes,omitempty"`
	Metrics            map[string]float64 `json:"metrics,omitempty"`
	Timestamp          time.Time          `json:"timestamp,omitempty"`
}

type OTelSignalPayload struct {
	ClusterID string       `json:"cluster_id,omitempty"`
	Records   []OTelRecord `json:"records,omitempty"`
	// Single-record shorthand fields for ergonomic collector/webhook forwarding:
	Name               string             `json:"name,omitempty"`
	SignalType         string             `json:"signal_type,omitempty"`
	SeverityText       string             `json:"severity_text,omitempty"`
	Body               string             `json:"body,omitempty"`
	Value              *float64           `json:"value,omitempty"`
	ResourceAttributes map[string]string  `json:"resource_attributes,omitempty"`
	Attributes         map[string]string  `json:"attributes,omitempty"`
	Metrics            map[string]float64 `json:"metrics,omitempty"`
	Timestamp          time.Time          `json:"timestamp,omitempty"`
}

// NormalizeOTelPayload converts OpenTelemetry metric/log/anomaly records into validated OpenCube Signals.
func NormalizeOTelPayload(clusterID, actorID, monitoringBaseURL string, payload OTelSignalPayload) ([]domain.Signal, error) {
	records := payload.Records
	if len(records) == 0 && (payload.Name != "" || payload.SignalType != "" || payload.Body != "") {
		records = []OTelRecord{{
			Name:               payload.Name,
			SignalType:         payload.SignalType,
			SeverityText:       payload.SeverityText,
			Body:               payload.Body,
			Value:              payload.Value,
			ResourceAttributes: payload.ResourceAttributes,
			Attributes:         payload.Attributes,
			Metrics:            payload.Metrics,
			Timestamp:          payload.Timestamp,
		}}
	}

	var out []domain.Signal
	for _, rec := range records {
		attrs := mergeStringMaps(payload.ResourceAttributes, mergeStringMaps(rec.ResourceAttributes, rec.Attributes))

		ns := firstMapVal(attrs, "k8s.namespace.name", "namespace", "service.namespace")
		if ns == "" {
			ns = "default"
		}
		if err := domain.ValidateDNS1123Label(ns); err != nil {
			return nil, fmt.Errorf("invalid otel namespace %q: %w", ns, err)
		}

		kind := firstMapVal(attrs, "k8s.workload.kind", "kind")
		resName := firstMapVal(attrs, "k8s.deployment.name", "deployment", "k8s.workload.name", "workload")
		if resName == "" && attrs["k8s.statefulset.name"] != "" {
			if kind == "" {
				kind = "StatefulSet"
			}
			resName = attrs["k8s.statefulset.name"]
		}
		if resName == "" && attrs["k8s.daemonset.name"] != "" {
			if kind == "" {
				kind = "DaemonSet"
			}
			resName = attrs["k8s.daemonset.name"]
		}
		if resName == "" && attrs["k8s.pod.name"] != "" {
			resName = inferDeploymentFromPodName(attrs["k8s.pod.name"])
		}
		if resName == "" {
			resName = firstMapVal(attrs, "service.name", "app")
		}
		if resName == "" {
			continue
		}
		if err := domain.ValidateDNS1123Subdomain(resName); err != nil {
			return nil, fmt.Errorf("invalid otel resource_name %q: %w", resName, err)
		}
		if kind == "" {
			kind = "Deployment"
		}
		if err := validateSignalKind(kind); err != nil {
			return nil, fmt.Errorf("invalid otel workload kind %q: %w", kind, err)
		}

		containerName := firstMapVal(attrs, "k8s.container.name", "container")
		if containerName != "" {
			if err := domain.ValidateDNS1123Label(containerName); err != nil {
				return nil, fmt.Errorf("invalid otel container_name %q: %w", containerName, err)
			}
		}

		sigType, actionable := classifyOTelSignal(rec)
		if !actionable {
			continue
		}
		if len(sigType) > 128 {
			sigType = sigType[:128]
		}

		sev := mapOTelSeverity(rec.SeverityText, sigType)
		metrics := make(map[string]float64)
		for k, v := range rec.Metrics {
			metrics[k] = v
		}
		if rec.Name != "" && rec.Value != nil {
			metrics[rec.Name] = *rec.Value
		}

		msg := strings.TrimSpace(rec.Body)
		if msg == "" {
			if rec.Name != "" && rec.Value != nil {
				msg = fmt.Sprintf("OpenTelemetry signal %s (%.2f) on %s/%s", rec.Name, *rec.Value, ns, resName)
			} else if rec.Name != "" {
				msg = fmt.Sprintf("OpenTelemetry signal %s on %s/%s", rec.Name, ns, resName)
			} else {
				msg = fmt.Sprintf("OpenTelemetry signal %s on %s/%s", sigType, ns, resName)
			}
		}

		ts := rec.Timestamp
		if ts.IsZero() {
			ts = time.Now().UTC()
		}

		out = append(out, domain.Signal{
			ClusterID:     clusterID,
			Source:        "opentelemetry",
			Type:          sigType,
			Severity:      sev,
			Namespace:     ns,
			Kind:          kind,
			ResourceName:  resName,
			ContainerName: containerName,
			Message:       msg,
			Metrics:       metrics,
			Labels:        attrs,
			MonitoringURL: buildMonitoringDeepLink(monitoringBaseURL, clusterID, ns, resName),
			ActorID:       actorID,
			ObservedAt:    ts.UTC(),
		})
	}

	return out, nil
}

func classifyOTelSignal(rec OTelRecord) (string, bool) {
	if explicit := strings.TrimSpace(rec.SignalType); explicit != "" {
		return explicit, true
	}
	nameLower := strings.ToLower(strings.TrimSpace(rec.Name))
	bodyLower := strings.ToLower(strings.TrimSpace(rec.Body))

	switch {
	case strings.Contains(nameLower, "oom") || strings.Contains(bodyLower, "oomkilled") || strings.Contains(bodyLower, "out of memory"):
		return "OOMKilled", true
	case strings.Contains(nameLower, "memory.utilization") || strings.Contains(nameLower, "memory.usage_ratio"):
		if rec.Value != nil && *rec.Value < 0.85 {
			return "", false
		}
		return "HighMemorySaturation", true
	case strings.Contains(nameLower, "crashloop") || strings.Contains(bodyLower, "crashloopbackoff"):
		return "CrashLoopBackOff", true
	case strings.Contains(nameLower, "restarts"):
		if rec.Value != nil && *rec.Value < 3 {
			return "", false
		}
		return "CrashLoopBackOff", true
	case strings.Contains(nameLower, "cpu.utilization") || strings.Contains(nameLower, "saturation"):
		if rec.Value != nil && *rec.Value < 0.85 {
			return "", false
		}
		return "HighSaturation", true
	case strings.Contains(nameLower, "probe") || strings.Contains(bodyLower, "liveness probe") || strings.Contains(bodyLower, "readiness probe"):
		return "ProbeUnhealthy", true
	case nameLower != "":
		cleaned := strings.Trim(safeAlertTypeRe.ReplaceAllString(rec.Name, "_"), "_")
		if cleaned == "" {
			return "OTelAnomaly", true
		}
		return cleaned, true
	case bodyLower != "":
		return "OTelLogAnomaly", true
	default:
		return "", false
	}
}

func mapOTelSeverity(raw, sigType string) domain.Severity {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "fatal", "critical":
		return domain.SeverityCritical
	case "error", "err", "high":
		return domain.SeverityHigh
	case "warn", "warning", "medium":
		return domain.SeverityMedium
	case "info":
		return domain.SeverityInfo
	case "low", "debug":
		return domain.SeverityLow
	}
	if sigType == "CrashLoopBackOff" {
		return domain.SeverityCritical
	}
	if sigType == "OOMKilled" {
		return domain.SeverityHigh
	}
	return domain.SeverityMedium
}

func validateSignalKind(kind string) error {
	switch kind {
	case "Deployment", "StatefulSet", "DaemonSet", "Pod":
		return nil
	default:
		return fmt.Errorf("unsupported kind %q: must be Deployment, StatefulSet, DaemonSet, or Pod", kind)
	}
}
