package signals

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
)

const (
	maxCloudSignalMessageLen = 2048
	maxCloudSignalLabels     = 64
	maxCloudSignalLabelKey   = 128
	maxCloudSignalLabelVal   = 512
)

func truncateSignalMsg(msg string) string {
	if len(msg) <= maxCloudSignalMessageLen {
		return msg
	}
	return msg[:maxCloudSignalMessageLen]
}

func capSignalLabels(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		if strings.TrimSpace(k) != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	limit := len(keys)
	if limit > maxCloudSignalLabels {
		limit = maxCloudSignalLabels
	}
	out := make(map[string]string, limit)
	for _, k := range keys[:limit] {
		ck := strings.TrimSpace(k)
		if len(ck) > maxCloudSignalLabelKey {
			ck = ck[:maxCloudSignalLabelKey]
		}
		cv := strings.TrimSpace(in[k])
		if len(cv) > maxCloudSignalLabelVal {
			cv = cv[:maxCloudSignalLabelVal]
		}
		out[ck] = cv
	}
	return out
}

// DatadogTags accepts Datadog tags encoded as a JSON array of "k:v" strings,
// a comma-separated "k:v,k2:v2" string, or a JSON object map[string]string.
type DatadogTags map[string]string

func (t *DatadogTags) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*t = nil
		return nil
	}

	var list []string
	if err := json.Unmarshal(data, &list); err == nil {
		res := make(map[string]string, len(list))
		for _, entry := range list {
			addKVTag(res, entry)
		}
		*t = res
		return nil
	}

	var rawStr string
	if err := json.Unmarshal(data, &rawStr); err == nil {
		res := make(map[string]string)
		for _, part := range strings.Split(rawStr, ",") {
			addKVTag(res, part)
		}
		*t = res
		return nil
	}

	var obj map[string]string
	if err := json.Unmarshal(data, &obj); err == nil {
		*t = obj
		return nil
	}

	return fmt.Errorf("unsupported datadog tags format")
}

func addKVTag(dst map[string]string, raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	if idx := strings.IndexByte(raw, ':'); idx > 0 {
		k := strings.TrimSpace(raw[:idx])
		v := strings.TrimSpace(raw[idx+1:])
		if k != "" {
			dst[k] = v
		}
		return
	}
	dst[raw] = "true"
}

type DatadogEvent struct {
	ID              string      `json:"id,omitempty"`
	Title           string      `json:"title,omitempty"`
	AlertTitle      string      `json:"alert_title,omitempty"`
	Body            string      `json:"body,omitempty"`
	TextOnlyMsg     string      `json:"text_only_msg,omitempty"`
	AlertType       string      `json:"alert_type,omitempty"`       // error, warning, info, success
	AlertTransition string      `json:"alert_transition,omitempty"` // Triggered, Re-Triggered, Recovered, No Data
	EventStatus     string      `json:"event_status,omitempty"`
	Priority        string      `json:"priority,omitempty"` // P1..P5, normal, low
	AlertMetric     string      `json:"alert_metric,omitempty"`
	MetricValue     *float64    `json:"metric_value,omitempty"`
	Tags            DatadogTags `json:"tags,omitempty"`
	Link            string      `json:"link,omitempty"`
	DateEpoch       int64       `json:"date,omitempty"`
	LastUpdated     int64       `json:"last_updated,omitempty"`
}

type DatadogWebhookPayload struct {
	ClusterID string         `json:"cluster_id,omitempty"`
	Events    []DatadogEvent `json:"events,omitempty"`
	// Single-event webhook fields directly on top-level payload:
	ID              string      `json:"id,omitempty"`
	Title           string      `json:"title,omitempty"`
	AlertTitle      string      `json:"alert_title,omitempty"`
	Body            string      `json:"body,omitempty"`
	TextOnlyMsg     string      `json:"text_only_msg,omitempty"`
	AlertType       string      `json:"alert_type,omitempty"`
	AlertTransition string      `json:"alert_transition,omitempty"`
	EventStatus     string      `json:"event_status,omitempty"`
	Priority        string      `json:"priority,omitempty"`
	AlertMetric     string      `json:"alert_metric,omitempty"`
	MetricValue     *float64    `json:"metric_value,omitempty"`
	Tags            DatadogTags `json:"tags,omitempty"`
	Link            string      `json:"link,omitempty"`
	DateEpoch       int64       `json:"date,omitempty"`
	LastUpdated     int64       `json:"last_updated,omitempty"`
}

// NormalizeDatadogWebhook converts Datadog monitor webhook notifications into validated OpenCube Signals,
// filtering out recovered/OK transitions and enforcing strict DNS-1123 and HTTP URL validation.
func NormalizeDatadogWebhook(clusterID, actorID, monitoringBaseURL string, payload DatadogWebhookPayload) ([]domain.Signal, error) {
	events := payload.Events
	if len(events) == 0 && (payload.Title != "" || payload.AlertTitle != "" || payload.AlertMetric != "" || payload.Body != "" || payload.TextOnlyMsg != "") {
		events = []DatadogEvent{{
			ID:              payload.ID,
			Title:           payload.Title,
			AlertTitle:      payload.AlertTitle,
			Body:            payload.Body,
			TextOnlyMsg:     payload.TextOnlyMsg,
			AlertType:       payload.AlertType,
			AlertTransition: payload.AlertTransition,
			EventStatus:     payload.EventStatus,
			Priority:        payload.Priority,
			AlertMetric:     payload.AlertMetric,
			MetricValue:     payload.MetricValue,
			Tags:            payload.Tags,
			Link:            payload.Link,
			DateEpoch:       payload.DateEpoch,
			LastUpdated:     payload.LastUpdated,
		}}
	}

	var out []domain.Signal
	for _, ev := range events {
		transition := strings.ToLower(strings.TrimSpace(ev.AlertTransition))
		status := strings.ToLower(strings.TrimSpace(ev.EventStatus))
		alertType := strings.ToLower(strings.TrimSpace(ev.AlertType))
		if transition == "recovered" || transition == "ok" || transition == "no data" ||
			status == "recovered" || status == "ok" || status == "resolved" || alertType == "success" {
			continue
		}

		tags := map[string]string(ev.Tags)
		ns := firstMapVal(tags, "kube_namespace", "kubernetes_namespace", "k8s.namespace.name", "namespace")
		if ns == "" {
			ns = "default"
		}
		if err := domain.ValidateDNS1123Label(ns); err != nil {
			return nil, fmt.Errorf("invalid datadog namespace %q: %w", ns, err)
		}

		kind := firstMapVal(tags, "kube_workload_kind", "workload_kind", "kind")
		resName := firstMapVal(tags, "kube_deployment", "deployment", "kube_workload_name", "workload")
		if resName == "" && firstMapVal(tags, "kube_stateful_set", "statefulset") != "" {
			if kind == "" {
				kind = "StatefulSet"
			}
			resName = firstMapVal(tags, "kube_stateful_set", "statefulset")
		}
		if resName == "" && firstMapVal(tags, "kube_daemon_set", "daemonset") != "" {
			if kind == "" {
				kind = "DaemonSet"
			}
			resName = firstMapVal(tags, "kube_daemon_set", "daemonset")
		}
		if resName == "" && firstMapVal(tags, "pod_name", "kube_pod_name", "pod") != "" {
			resName = inferDeploymentFromPodName(firstMapVal(tags, "pod_name", "kube_pod_name", "pod"))
		}
		if resName == "" {
			resName = firstMapVal(tags, "kube_service", "service", "app")
		}
		if resName == "" {
			continue
		}
		if err := domain.ValidateDNS1123Subdomain(resName); err != nil {
			return nil, fmt.Errorf("invalid datadog resource_name %q: %w", resName, err)
		}
		if kind == "" {
			kind = "Deployment"
		}
		if err := validateSignalKind(kind); err != nil {
			return nil, fmt.Errorf("invalid datadog workload kind %q: %w", kind, err)
		}

		containerName := firstMapVal(tags, "kube_container_name", "container_name", "container")
		if containerName != "" {
			if err := domain.ValidateDNS1123Label(containerName); err != nil {
				return nil, fmt.Errorf("invalid datadog container_name %q: %w", containerName, err)
			}
		}

		title := firstNonEmptyStr(ev.AlertTitle, ev.Title, ev.AlertMetric)
		body := firstNonEmptyStr(ev.TextOnlyMsg, ev.Body)
		sigType := classifyCloudAlertSignal(title, ev.AlertMetric, body, "DatadogMonitorAlert")
		if len(sigType) > 128 {
			sigType = sigType[:128]
		}

		sev := mapDatadogSeverity(ev.Priority, ev.AlertType, tags["severity"])
		msg := body
		if msg == "" {
			msg = fmt.Sprintf("Datadog monitor %s triggered on %s/%s", title, ns, resName)
		}
		msg = truncateSignalMsg(msg)

		var metrics map[string]float64
		if ev.MetricValue != nil {
			mKey := strings.TrimSpace(ev.AlertMetric)
			if mKey == "" {
				mKey = "datadog_metric_value"
			}
			metrics = map[string]float64{mKey: *ev.MetricValue}
		}

		monURL := buildMonitoringDeepLink(monitoringBaseURL, clusterID, ns, resName)
		if monURL == "" {
			candidate := strings.TrimSpace(ev.Link)
			if candidate != "" && domain.ValidateHTTPURL(candidate) == nil {
				monURL = candidate
			}
		}

		ts := time.Now().UTC()
		if ev.DateEpoch > 0 {
			ts = parseEpochTimestamp(ev.DateEpoch)
		} else if ev.LastUpdated > 0 {
			ts = parseEpochTimestamp(ev.LastUpdated)
		}

		out = append(out, domain.Signal{
			ClusterID:     clusterID,
			Source:        "datadog",
			Type:          sigType,
			Severity:      sev,
			Namespace:     ns,
			Kind:          kind,
			ResourceName:  resName,
			ContainerName: containerName,
			Message:       msg,
			Metrics:       metrics,
			Labels:        capSignalLabels(tags),
			MonitoringURL: monURL,
			ActorID:       actorID,
			ObservedAt:    ts,
		})
	}

	return out, nil
}

type CloudWatchDimension struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func (d *CloudWatchDimension) UnmarshalJSON(data []byte) error {
	var raw map[string]string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	for k, v := range raw {
		switch strings.ToLower(k) {
		case "name":
			d.Name = v
		case "value":
			d.Value = v
		}
	}
	return nil
}

type CloudWatchTrigger struct {
	MetricName string                `json:"MetricName,omitempty"`
	Namespace  string                `json:"Namespace,omitempty"`
	Threshold  *float64              `json:"Threshold,omitempty"`
	Dimensions []CloudWatchDimension `json:"Dimensions,omitempty"`
}

type CloudWatchSingleAlarm struct {
	AlarmName        string            `json:"AlarmName,omitempty"`
	AlarmDescription string            `json:"AlarmDescription,omitempty"`
	AlarmArn         string            `json:"AlarmArn,omitempty"`
	NewStateValue    string            `json:"NewStateValue,omitempty"` // ALARM, OK, INSUFFICIENT_DATA
	NewStateReason   string            `json:"NewStateReason,omitempty"`
	StateChangeTime  string            `json:"StateChangeTime,omitempty"`
	Region           string            `json:"Region,omitempty"`
	Severity         string            `json:"Severity,omitempty"`
	AlarmURL         string            `json:"AlarmURL,omitempty"`
	Trigger          CloudWatchTrigger `json:"Trigger,omitempty"`
	Labels           map[string]string `json:"Labels,omitempty"`
}

type CloudWatchAlarmPayload struct {
	ClusterID string                  `json:"cluster_id,omitempty"`
	Alarms    []CloudWatchSingleAlarm `json:"alarms,omitempty"`

	// AWS SNS notification envelope fields (SubscribeURL is intentionally never read or fetched):
	Type    string `json:"Type,omitempty"`
	Subject string `json:"Subject,omitempty"`
	Message string `json:"Message,omitempty"`

	// Direct CloudWatch alarm fields:
	AlarmName        string            `json:"AlarmName,omitempty"`
	AlarmDescription string            `json:"AlarmDescription,omitempty"`
	AlarmArn         string            `json:"AlarmArn,omitempty"`
	NewStateValue    string            `json:"NewStateValue,omitempty"`
	NewStateReason   string            `json:"NewStateReason,omitempty"`
	StateChangeTime  string            `json:"StateChangeTime,omitempty"`
	Region           string            `json:"Region,omitempty"`
	Severity         string            `json:"Severity,omitempty"`
	AlarmURL         string            `json:"AlarmURL,omitempty"`
	Trigger          CloudWatchTrigger `json:"Trigger,omitempty"`
	Labels           map[string]string `json:"Labels,omitempty"`
}

// UnpackCloudWatchAlarms extracts CloudWatchSingleAlarm records from direct, batch, or SNS Notification envelopes.
// Non-notification SNS envelopes (SubscriptionConfirmation / UnsubscribeConfirmation) return ignored=true without fetching SubscribeURL.
func UnpackCloudWatchAlarms(payload CloudWatchAlarmPayload) ([]CloudWatchSingleAlarm, bool, error) {
	if len(payload.Alarms) > 0 {
		return payload.Alarms, false, nil
	}
	if strings.EqualFold(strings.TrimSpace(payload.Type), "SubscriptionConfirmation") ||
		strings.EqualFold(strings.TrimSpace(payload.Type), "UnsubscribeConfirmation") {
		// Never auto-follow SubscribeURL (prevents SSRF); simply ignore non-notification envelopes.
		return nil, true, nil
	}
	if strings.TrimSpace(payload.Message) != "" {
		var embedded CloudWatchSingleAlarm
		if err := json.Unmarshal([]byte(payload.Message), &embedded); err != nil {
			return nil, false, fmt.Errorf("decode SNS CloudWatch alarm Message: %w", err)
		}
		return []CloudWatchSingleAlarm{embedded}, false, nil
	}
	if payload.AlarmName != "" || payload.Trigger.MetricName != "" || payload.NewStateReason != "" {
		return []CloudWatchSingleAlarm{{
			AlarmName:        payload.AlarmName,
			AlarmDescription: payload.AlarmDescription,
			AlarmArn:         payload.AlarmArn,
			NewStateValue:    payload.NewStateValue,
			NewStateReason:   payload.NewStateReason,
			StateChangeTime:  payload.StateChangeTime,
			Region:           payload.Region,
			Severity:         payload.Severity,
			AlarmURL:         payload.AlarmURL,
			Trigger:          payload.Trigger,
			Labels:           payload.Labels,
		}}, false, nil
	}
	return nil, false, nil
}

// NormalizeCloudWatchAlarm converts AWS CloudWatch Alarm payloads (either direct EventBridge/webhook JSON
// or SNS Notification envelopes) into validated OpenCube Signals, requiring active ALARM state.
func NormalizeCloudWatchAlarm(clusterID, actorID, monitoringBaseURL string, payload CloudWatchAlarmPayload) ([]domain.Signal, error) {
	alarms, ignored, err := UnpackCloudWatchAlarms(payload)
	if err != nil {
		return nil, err
	}
	if ignored {
		return nil, nil
	}

	var out []domain.Signal
	for _, al := range alarms {
		state := strings.ToUpper(strings.TrimSpace(al.NewStateValue))
		if state != "ALARM" {
			continue
		}

		dims := make(map[string]string, (len(al.Trigger.Dimensions)+len(al.Labels))*2)
		for k, v := range al.Labels {
			ck := strings.TrimSpace(k)
			cv := strings.TrimSpace(v)
			if ck != "" {
				dims[ck] = cv
				dims[strings.ToLower(ck)] = cv
			}
		}
		for _, d := range al.Trigger.Dimensions {
			k := strings.TrimSpace(d.Name)
			v := strings.TrimSpace(d.Value)
			if k != "" {
				dims[k] = v
				dims[strings.ToLower(k)] = v
			}
		}

		ns := firstMapVal(dims, "Namespace", "KubernetesNamespace", "kubernetes_namespace", "k8s_namespace", "namespace")
		if ns == "" {
			ns = "default"
		}
		if err := domain.ValidateDNS1123Label(ns); err != nil {
			return nil, fmt.Errorf("invalid cloudwatch namespace %q: %w", ns, err)
		}

		kind := firstMapVal(dims, "WorkloadKind", "workload_kind", "Kind", "kind")
		resName := firstMapVal(dims, "Deployment", "deployment", "Workload", "workload")
		if resName == "" && firstMapVal(dims, "StatefulSet", "statefulset") != "" {
			if kind == "" {
				kind = "StatefulSet"
			}
			resName = firstMapVal(dims, "StatefulSet", "statefulset")
		}
		if resName == "" && firstMapVal(dims, "DaemonSet", "daemonset") != "" {
			if kind == "" {
				kind = "DaemonSet"
			}
			resName = firstMapVal(dims, "DaemonSet", "daemonset")
		}
		if resName == "" && firstMapVal(dims, "PodName", "podname", "pod_name", "pod") != "" {
			resName = inferDeploymentFromPodName(firstMapVal(dims, "PodName", "podname", "pod_name", "pod"))
		}
		if resName == "" {
			resName = firstMapVal(dims, "Service", "service", "App", "app")
		}
		if resName == "" {
			continue
		}
		if err := domain.ValidateDNS1123Subdomain(resName); err != nil {
			return nil, fmt.Errorf("invalid cloudwatch resource_name %q: %w", resName, err)
		}
		if kind == "" {
			kind = "Deployment"
		}
		if err := validateSignalKind(kind); err != nil {
			return nil, fmt.Errorf("invalid cloudwatch workload kind %q: %w", kind, err)
		}

		containerName := firstMapVal(dims, "ContainerName", "containername", "container_name", "container")
		if containerName != "" {
			if err := domain.ValidateDNS1123Label(containerName); err != nil {
				return nil, fmt.Errorf("invalid cloudwatch container_name %q: %w", containerName, err)
			}
		}

		sigType := classifyCloudAlertSignal(al.AlarmName, al.Trigger.MetricName, al.AlarmDescription+" "+al.NewStateReason, "CloudWatchAlarm")
		if len(sigType) > 128 {
			sigType = sigType[:128]
		}

		sev := mapAlertSeverity(firstNonEmptyStr(al.Severity, dims["severity"]))
		if al.Severity == "" && dims["severity"] == "" {
			if sigType == "CrashLoopBackOff" {
				sev = domain.SeverityCritical
			} else {
				sev = domain.SeverityHigh
			}
		}

		msg := firstNonEmptyStr(al.NewStateReason, al.AlarmDescription)
		if msg == "" {
			msg = fmt.Sprintf("CloudWatch Alarm %s in ALARM state on %s/%s", al.AlarmName, ns, resName)
		}
		msg = truncateSignalMsg(msg)

		var metrics map[string]float64
		if al.Trigger.Threshold != nil {
			mKey := strings.TrimSpace(al.Trigger.MetricName)
			if mKey == "" {
				mKey = "cloudwatch_threshold"
			}
			metrics = map[string]float64{mKey: *al.Trigger.Threshold}
		}

		monURL := buildMonitoringDeepLink(monitoringBaseURL, clusterID, ns, resName)
		if monURL == "" {
			candidate := strings.TrimSpace(al.AlarmURL)
			if candidate != "" && domain.ValidateHTTPURL(candidate) == nil {
				monURL = candidate
			}
		}

		ts := time.Now().UTC()
		if rawTS := strings.TrimSpace(al.StateChangeTime); rawTS != "" {
			if parsed, err := parseCloudWatchTime(rawTS); err == nil {
				ts = parsed.UTC()
			}
		}

		cleanLabels := make(map[string]string, len(al.Labels)+len(al.Trigger.Dimensions)+2)
		for k, v := range al.Labels {
			cleanLabels[k] = v
		}
		for _, d := range al.Trigger.Dimensions {
			if strings.TrimSpace(d.Name) != "" {
				cleanLabels[strings.TrimSpace(d.Name)] = strings.TrimSpace(d.Value)
			}
		}
		if al.AlarmName != "" {
			cleanLabels["alarm_name"] = al.AlarmName
		}
		if al.Region != "" {
			cleanLabels["region"] = al.Region
		}

		out = append(out, domain.Signal{
			ClusterID:     clusterID,
			Source:        "cloudwatch",
			Type:          sigType,
			Severity:      sev,
			Namespace:     ns,
			Kind:          kind,
			ResourceName:  resName,
			ContainerName: containerName,
			Message:       msg,
			Metrics:       metrics,
			Labels:        capSignalLabels(cleanLabels),
			MonitoringURL: monURL,
			ActorID:       actorID,
			ObservedAt:    ts,
		})
	}

	return out, nil
}

func classifyCloudAlertSignal(title, metricName, description, fallback string) string {
	combined := strings.ToLower(title + " " + metricName + " " + description)
	switch {
	case strings.Contains(combined, "oom") || strings.Contains(combined, "out of memory"):
		return "OOMKilled"
	case strings.Contains(combined, "memory") && (strings.Contains(combined, "utilization") || strings.Contains(combined, "saturation") || strings.Contains(combined, "high") || strings.Contains(combined, "usage") || strings.Contains(combined, "overcommit")):
		return "HighMemorySaturation"
	case strings.Contains(combined, "crashloop") || strings.Contains(combined, "container_restarts") || strings.Contains(combined, "restarts"):
		return "CrashLoopBackOff"
	case strings.Contains(combined, "imagepull") || strings.Contains(combined, "errimagepull"):
		return "ImagePullBackOff"
	case strings.Contains(combined, "cpu") || strings.Contains(combined, "saturation") || strings.Contains(combined, "throttl"):
		return "HighSaturation"
	case strings.Contains(combined, "probe") || strings.Contains(combined, "liveness") || strings.Contains(combined, "readiness") || strings.Contains(combined, "unhealthy"):
		return "ProbeUnhealthy"
	default:
		cleaned := safeAlertTypeRe.ReplaceAllString(firstNonEmptyStr(title, metricName), "")
		if cleaned == "" {
			return fallback
		}
		return cleaned
	}
}

func mapDatadogSeverity(priority, alertType, tagSev string) domain.Severity {
	if tagSev != "" {
		return mapAlertSeverity(tagSev)
	}
	switch strings.ToLower(strings.TrimSpace(priority)) {
	case "p1", "sev1", "critical":
		return domain.SeverityCritical
	case "p2", "sev2", "high":
		return domain.SeverityHigh
	case "p3", "sev3", "medium", "normal":
		if strings.EqualFold(strings.TrimSpace(alertType), "error") {
			return domain.SeverityHigh
		}
		return domain.SeverityMedium
	case "p4", "p5", "low":
		return domain.SeverityLow
	}
	switch strings.ToLower(strings.TrimSpace(alertType)) {
	case "error", "critical":
		return domain.SeverityHigh
	case "warning", "warn":
		return domain.SeverityMedium
	case "info":
		return domain.SeverityInfo
	default:
		return domain.SeverityHigh
	}
}

func parseEpochTimestamp(v int64) time.Time {
	// Handle seconds vs milliseconds epochs gracefully.
	if v > 1_000_000_000_000 {
		return time.UnixMilli(v).UTC()
	}
	return time.Unix(v, 0).UTC()
}

func parseCloudWatchTime(raw string) (time.Time, error) {
	layouts := []string{
		time.RFC3339,
		time.RFC3339Nano,
		"2006-01-02T15:04:05.000+0000",
		"2006-01-02T15:04:05.000-0700",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized timestamp %q", raw)
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
