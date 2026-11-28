package signals

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/bugosvi/Opencube/internal/domain"
)

func TestNormalizeDatadogWebhook(t *testing.T) {
	rawJSON := `{
		"events": [
			{
				"id": "dd-ev-1",
				"alert_title": "[Kubernetes] Pod OOMKilled in payments",
				"text_only_msg": "Container checkout-api exceeded memory limit",
				"alert_type": "error",
				"alert_transition": "Triggered",
				"priority": "P1",
				"alert_metric": "kubernetes.memory.usage_pct",
				"metric_value": 98.4,
				"tags": ["kube_namespace:payments", "kube_deployment:checkout-api", "kube_container_name:api"],
				"link": "https://app.datadoghq.com/monitors/12345",
				"date": 1764288000
			},
			{
				"id": "dd-ev-2",
				"alert_title": "[Kubernetes] Recovered monitor",
				"alert_transition": "Recovered",
				"tags": "kube_namespace:payments,kube_deployment:checkout-api"
			}
		]
	}`

	var payload DatadogWebhookPayload
	if err := json.Unmarshal([]byte(rawJSON), &payload); err != nil {
		t.Fatalf("unmarshal datadog payload: %v", err)
	}

	sigs, err := NormalizeDatadogWebhook("cls-1", "agent-cls-1", "", payload)
	if err != nil {
		t.Fatalf("NormalizeDatadogWebhook: %v", err)
	}
	if len(sigs) != 1 {
		t.Fatalf("expected 1 actionable signal (recovered filtered), got %d", len(sigs))
	}
	s := sigs[0]
	if s.Source != "datadog" || s.Type != "OOMKilled" || s.Severity != domain.SeverityCritical {
		t.Fatalf("unexpected normalized datadog signal: %+v", s)
	}
	if s.Namespace != "payments" || s.Kind != "Deployment" || s.ResourceName != "checkout-api" || s.ContainerName != "api" {
		t.Fatalf("unexpected workload mapping: %+v", s)
	}
	if s.MonitoringURL != "https://app.datadoghq.com/monitors/12345" {
		t.Fatalf("expected datadog monitor link preserved, got %q", s.MonitoringURL)
	}

	// Reject non-DNS1123 namespace injection
	badPayload := DatadogWebhookPayload{
		Title: "CPU spike",
		Tags:  DatadogTags{"kube_namespace": "../etc/passwd", "kube_deployment": "checkout-api"},
	}
	if _, err := NormalizeDatadogWebhook("cls-1", "actor", "", badPayload); err == nil {
		t.Fatalf("expected path traversal namespace in Datadog tags to be rejected")
	}
}

func TestNormalizeCloudWatchAlarmDirectAndSNSEnvelope(t *testing.T) {
	thr := 92.5
	direct := CloudWatchAlarmPayload{
		Alarms: []CloudWatchSingleAlarm{
			{
				AlarmName:        "eks-prod-pod-cpu-saturation",
				NewStateValue:    "ALARM",
				NewStateReason:   "Threshold Crossed: pod_cpu_utilization 92.5 > 85.0",
				StateChangeTime:  "2026-11-28T00:15:00.000+0000",
				Region:           "eu-west-1",
				Trigger: CloudWatchTrigger{
					MetricName: "pod_cpu_utilization",
					Namespace:  "ContainerInsights",
					Threshold:  &thr,
					Dimensions: []CloudWatchDimension{
						{Name: "ClusterName", Value: "eks-prod"},
						{Name: "Namespace", Value: "payments"},
						{Name: "PodName", Value: "checkout-api-7f8b9c6d5-x9z2k"},
					},
				},
			},
			{
				AlarmName:     "eks-prod-ok-alarm",
				NewStateValue: "OK",
			},
		},
	}

	sigs, err := NormalizeCloudWatchAlarm("cls-eks", "operator@corp", "https://grafana.corp/d/eks", direct)
	if err != nil {
		t.Fatalf("NormalizeCloudWatchAlarm direct: %v", err)
	}
	if len(sigs) != 1 {
		t.Fatalf("expected 1 signal (OK filtered), got %d", len(sigs))
	}
	if sigs[0].Source != "cloudwatch" || sigs[0].Type != "HighSaturation" || sigs[0].ResourceName != "checkout-api" || sigs[0].Namespace != "payments" {
		t.Fatalf("unexpected direct CloudWatch signal: %+v", sigs[0])
	}

	// SNS Notification envelope wrapping a CloudWatch JSON message
	innerMsg, _ := json.Marshal(map[string]any{
		"AlarmName":      "eks-crashloop-restarts",
		"NewStateValue":  "ALARM",
		"NewStateReason": "Container restarts exceeded threshold",
		"Trigger": map[string]any{
			"MetricName": "pod_number_of_container_restarts",
			"Dimensions": []map[string]string{
				{"name": "Namespace", "value": "orders"},
				{"name": "Service", "value": "order-worker"},
			},
		},
	})
	snsPayload := CloudWatchAlarmPayload{
		Type:    "Notification",
		Subject: "ALARM: eks-crashloop-restarts",
		Message: string(innerMsg),
	}
	snsSigs, err := NormalizeCloudWatchAlarm("cls-eks", "operator@corp", "", snsPayload)
	if err != nil || len(snsSigs) != 1 {
		t.Fatalf("SNS CloudWatch normalization failed: %+v, err=%v", snsSigs, err)
	}
	if snsSigs[0].Type != "CrashLoopBackOff" || snsSigs[0].Severity != domain.SeverityCritical || snsSigs[0].ResourceName != "order-worker" {
		t.Fatalf("unexpected SNS CloudWatch signal: %+v", snsSigs[0])
	}

	// SubscriptionConfirmation must be safely ignored without network calls
	subConfirm := CloudWatchAlarmPayload{
		Type:    "SubscriptionConfirmation",
		Message: "not-json-alarm",
	}
	ignored, err := NormalizeCloudWatchAlarm("cls-eks", "operator@corp", "", subConfirm)
	if err != nil || len(ignored) != 0 {
		t.Fatalf("expected SubscriptionConfirmation to be safely ignored, got %+v, err=%v", ignored, err)
	}

	// Strict ALARM-only check (unrecognized state ignored), message truncation, label cap, lowercase Labels keys
	hugeLabels := make(map[string]string, 80)
	for i := 0; i < 80; i++ {
		hugeLabels[fmt.Sprintf("k%02d", i)] = "val"
	}
	hugeLabels["Namespace"] = "billing"
	hugeLabels["Deployment"] = "invoice-svc"
	strictPayload := CloudWatchAlarmPayload{
		Alarms: []CloudWatchSingleAlarm{
			{
				AlarmName:      "unrecognized-state-alarm",
				NewStateValue:  "PENDING_TEST",
				NewStateReason: "should be ignored",
				Labels:         map[string]string{"Namespace": "billing", "Deployment": "invoice-svc"},
			},
			{
				AlarmName:      "oom-alarm",
				NewStateValue:  "ALARM",
				NewStateReason: strings.Repeat("A", 4096),
				Labels:         hugeLabels,
			},
		},
	}
	strictSigs, err := NormalizeCloudWatchAlarm("cls-eks", "operator@corp", "", strictPayload)
	if err != nil || len(strictSigs) != 1 {
		t.Fatalf("expected exactly 1 ALARM-state signal, got %+v err=%v", strictSigs, err)
	}
	if len(strictSigs[0].Message) > 2048 {
		t.Fatalf("expected CloudWatch message truncated to <=2048 chars, got %d", len(strictSigs[0].Message))
	}
	if len(strictSigs[0].Labels) > 64 {
		t.Fatalf("expected CloudWatch labels capped at <=64 entries, got %d", len(strictSigs[0].Labels))
	}
	if strictSigs[0].Namespace != "billing" || strictSigs[0].ResourceName != "invoice-svc" {
		t.Fatalf("expected mixed-case al.Labels keys resolved via lowercase lookup, got %+v", strictSigs[0])
	}
}
