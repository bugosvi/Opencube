package signals

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
)

type AlertmanagerAlert struct {
	Status       string            `json:"status"` // firing, resolved
	Labels       map[string]string `json:"labels"`
	Annotations  map[string]string `json:"annotations"`
	StartsAt     time.Time         `json:"startsAt"`
	EndsAt       time.Time         `json:"endsAt,omitempty"`
	GeneratorURL string            `json:"generatorURL,omitempty"`
}

type AlertmanagerPayload struct {
	Version           string              `json:"version,omitempty"`
	GroupKey          string              `json:"groupKey,omitempty"`
	Status            string              `json:"status,omitempty"` // firing, resolved
	Receiver          string              `json:"receiver,omitempty"`
	CommonLabels      map[string]string   `json:"commonLabels,omitempty"`
	CommonAnnotations map[string]string   `json:"commonAnnotations,omitempty"`
	ExternalURL       string              `json:"externalURL,omitempty"`
	Alerts            []AlertmanagerAlert `json:"alerts"`
}

var safeAlertTypeRe = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)

// NormalizeAlertmanagerWebhook converts firing Prometheus Alertmanager webhook payloads into
// validated OpenCube Signals, ignoring resolved alerts and rejecting unsafe inputs.
func NormalizeAlertmanagerWebhook(clusterID, actorID, monitoringBaseURL string, payload AlertmanagerPayload) ([]domain.Signal, error) {
	var out []domain.Signal

	for _, alert := range payload.Alerts {
		st := strings.TrimSpace(alert.Status)
		if st == "" {
			st = strings.TrimSpace(payload.Status)
		}
		if strings.EqualFold(st, "resolved") {
			continue
		}

		labels := mergeStringMaps(payload.CommonLabels, alert.Labels)
		annotations := mergeStringMaps(payload.CommonAnnotations, alert.Annotations)

		alertName := strings.TrimSpace(labels["alertname"])
		if alertName == "" {
			alertName = strings.TrimSpace(labels["signal_type"])
		}
		if alertName == "" {
			continue
		}

		ns := firstMapVal(labels, "namespace", "exported_namespace", "k8s_namespace")
		if ns == "" {
			ns = "default"
		}
		if err := domain.ValidateDNS1123Label(ns); err != nil {
			return nil, fmt.Errorf("invalid alertmanager namespace %q: %w", ns, err)
		}

		kind := firstMapVal(labels, "kind", "workload_kind")
		resName := firstMapVal(labels, "deployment", "workload", "resource", "app", "service")
		if resName == "" && labels["statefulset"] != "" {
			if kind == "" {
				kind = "StatefulSet"
			}
			resName = labels["statefulset"]
		}
		if resName == "" && labels["daemonset"] != "" {
			if kind == "" {
				kind = "DaemonSet"
			}
			resName = labels["daemonset"]
		}
		if resName == "" && labels["pod"] != "" {
			resName = inferDeploymentFromPodName(labels["pod"])
		}
		if resName == "" {
			continue
		}
		if err := domain.ValidateDNS1123Subdomain(resName); err != nil {
			return nil, fmt.Errorf("invalid alertmanager resource_name %q: %w", resName, err)
		}
		if kind == "" {
			kind = "Deployment"
		}
		if err := validateSignalKind(kind); err != nil {
			return nil, fmt.Errorf("invalid alertmanager workload kind %q: %w", kind, err)
		}
		containerName := strings.TrimSpace(labels["container"])
		if containerName != "" {
			if err := domain.ValidateDNS1123Label(containerName); err != nil {
				return nil, fmt.Errorf("invalid alertmanager container_name %q: %w", containerName, err)
			}
		}

		sigType := mapAlertNameToSignalType(alertName, annotations)
		if len(sigType) > 128 {
			sigType = sigType[:128]
		}
		sev := mapAlertSeverity(labels["severity"])

		msg := firstMapVal(annotations, "description", "summary", "message")
		if msg == "" {
			msg = fmt.Sprintf("Alertmanager firing alert %s on %s/%s", alertName, ns, resName)
		}

		monURL := buildMonitoringDeepLink(monitoringBaseURL, clusterID, ns, resName)
		if monURL == "" {
			candidate := strings.TrimSpace(alert.GeneratorURL)
			if candidate != "" && domain.ValidateHTTPURL(candidate) == nil {
				monURL = candidate
			}
		}

		ts := alert.StartsAt
		if ts.IsZero() {
			ts = time.Now().UTC()
		}

		out = append(out, domain.Signal{
			ClusterID:     clusterID,
			Source:        "alertmanager",
			Type:          sigType,
			Severity:      sev,
			Namespace:     ns,
			Kind:          kind,
			ResourceName:  resName,
			ContainerName: containerName,
			Message:       msg,
			Labels:        labels,
			MonitoringURL: monURL,
			ActorID:       actorID,
			ObservedAt:    ts.UTC(),
		})
	}

	return out, nil
}

func mapAlertNameToSignalType(alertName string, annotations map[string]string) string {
	lower := strings.ToLower(strings.TrimSpace(alertName))
	descLower := strings.ToLower(annotations["description"] + " " + annotations["summary"])
	switch {
	case strings.Contains(lower, "oom") || strings.Contains(descLower, "oomkilled"):
		return "OOMKilled"
	case strings.Contains(lower, "memory") && (strings.Contains(lower, "high") || strings.Contains(lower, "saturation") || strings.Contains(lower, "overcommit")):
		return "HighMemorySaturation"
	case strings.Contains(lower, "crashloop") || strings.Contains(lower, "restarts"):
		return "CrashLoopBackOff"
	case strings.Contains(lower, "imagepull"):
		return "ImagePullBackOff"
	case strings.Contains(lower, "saturation") || strings.Contains(lower, "cputhrottling") || strings.Contains(lower, "highcpu") || strings.Contains(lower, "cpuovercommit"):
		return "HighSaturation"
	case strings.Contains(lower, "probe") || strings.Contains(lower, "liveness") || strings.Contains(lower, "readiness") || strings.Contains(lower, "notready"):
		return "ProbeUnhealthy"
	default:
		cleaned := safeAlertTypeRe.ReplaceAllString(alertName, "")
		if cleaned == "" {
			return "AlertmanagerAnomaly"
		}
		return cleaned
	}
}

func mapAlertSeverity(raw string) domain.Severity {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "page", "fatal", "sev1", "p1":
		return domain.SeverityCritical
	case "high", "error", "major", "sev2", "p2":
		return domain.SeverityHigh
	case "warning", "warn", "medium", "sev3", "p3":
		return domain.SeverityMedium
	case "low", "minor", "ticket", "sev4", "p4":
		return domain.SeverityLow
	case "info", "informational":
		return domain.SeverityInfo
	default:
		return domain.SeverityHigh
	}
}

func mergeStringMaps(base, override map[string]string) map[string]string {
	if len(base) == 0 && len(override) == 0 {
		return nil
	}
	out := make(map[string]string, len(base)+len(override))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range override {
		out[k] = v
	}
	return out
}

func firstMapVal(m map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(m[k]); v != "" {
			return v
		}
	}
	return ""
}
