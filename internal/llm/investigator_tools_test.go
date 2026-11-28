package llm_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/llm"
)

type scriptedToolExecutor struct {
	calls []string
}

func (s *scriptedToolExecutor) Execute(_ context.Context, name string, args json.RawMessage) (string, error) {
	s.calls = append(s.calls, name)
	switch name {
	case llm.ToolGetPodLogs:
		return "OOMKilled: Memory cgroup out of memory: Killed process checkout-api", nil
	case llm.ToolGetWorkloadManifest:
		return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: checkout-api\nspec:\n  template:\n    spec:\n      containers:\n      - name: checkout-api\n        resources:\n          limits:\n            memory: 512Mi\n", nil
	default:
		return "", fmt.Errorf("unexpected tool %s args=%s", name, string(args))
	}
}

func TestInvestigatorMultiTurnToolCallingLoop(t *testing.T) {
	var turn atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		n := turn.Add(1)
		switch n {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "gpt-4o-mini",
				"choices": []map[string]any{{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "call_logs",
							"type": "function",
							"function": map[string]string{
								"name":      llm.ToolGetPodLogs,
								"arguments": `{"namespace":"payments","pod":"checkout-api","tail":40}`,
							},
						}},
					},
				}},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "gpt-4o-mini",
				"choices": []map[string]any{{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "call_manifest",
							"type": "function",
							"function": map[string]string{
								"name":      llm.ToolGetWorkloadManifest,
								"arguments": `{"namespace":"payments","workload":"checkout-api"}`,
							},
						}},
					},
				}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "gpt-4o-mini",
				"choices": []map[string]any{{
					"message": map[string]any{
						"role":    "assistant",
						"content": `{"root_cause":"Memory limit 512Mi exceeded","confidence":0.93,"recommended_action":"rightsize-memory","summary":"Confirmed OOM via logs+manifest"}`,
					},
				}},
			})
		}
	}))
	defer srv.Close()

	inv, err := llm.NewInvestigator(llm.Config{
		Endpoint:   srv.URL + "/v1/chat/completions",
		HTTPClient: srv.Client(),
		Model:      "gpt-4o-mini",
	})
	if err != nil {
		t.Fatalf("NewInvestigator: %v", err)
	}
	exec := &scriptedToolExecutor{}
	report, err := inv.Investigate(context.Background(), llm.InvestigationInput{
		Incident: &domain.Incident{
			ID: "inc-tools", Namespace: "payments", ResourceName: "checkout-api",
			SignalType: "OOMKilled", Severity: domain.SeverityHigh,
		},
		ToolExecutor: exec,
	})
	if err != nil {
		t.Fatalf("Investigate: %v", err)
	}
	if report.RecommendedAction != "rightsize-memory" {
		t.Fatalf("expected rightsize-memory, got %+v", report)
	}
	if len(report.ToolTrace) != 2 {
		t.Fatalf("expected 2 tool trace steps, got %d (%+v)", len(report.ToolTrace), report.ToolTrace)
	}
	if report.ToolTrace[0].Tool != llm.ToolGetPodLogs || report.ToolTrace[1].Tool != llm.ToolGetWorkloadManifest {
		t.Fatalf("unexpected tool order: %+v", report.ToolTrace)
	}
	if len(exec.calls) != 2 {
		t.Fatalf("expected executor called twice, got %v", exec.calls)
	}
	if report.ToolTrace[0].OutputPreview == "" {
		t.Fatalf("expected output preview on tool trace")
	}
}

func TestInvestigatorCapsMaxToolTurnsAndRejectsUnknownTool(t *testing.T) {
	var turn atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := turn.Add(1)
		if n <= llm.MaxToolTurns {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "gpt-4o-mini",
				"choices": []map[string]any{{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   fmt.Sprintf("call_bad_%d", n),
							"type": "function",
							"function": map[string]string{
								"name":      "delete_pod",
								"arguments": `{"namespace":"payments","pod":"checkout-api"}`,
							},
						}},
					},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "gpt-4o-mini",
			"choices": []map[string]any{{
				"message": map[string]any{
					"role":    "assistant",
					"content": `{"root_cause":"Unable to mutate via disallowed tools","confidence":0.7,"recommended_action":"inspect-workload-logs","summary":"Capped tool turns"}`,
				},
			}},
		})
	}))
	defer srv.Close()

	inv, err := llm.NewInvestigator(llm.Config{
		Endpoint:   srv.URL + "/v1/chat/completions",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewInvestigator: %v", err)
	}
	exec := &scriptedToolExecutor{}
	report, err := inv.Investigate(context.Background(), llm.InvestigationInput{
		Incident:     &domain.Incident{ID: "inc-cap", Namespace: "payments", ResourceName: "checkout-api", SignalType: "OOMKilled"},
		ToolExecutor: exec,
	})
	if err != nil {
		t.Fatalf("Investigate: %v", err)
	}
	if len(exec.calls) != 0 {
		t.Fatalf("disallowed tool must never execute, got calls=%v", exec.calls)
	}
	if len(report.ToolTrace) != llm.MaxToolTurns {
		t.Fatalf("expected %d rejected tool-trace steps, got %d", llm.MaxToolTurns, len(report.ToolTrace))
	}
	for _, step := range report.ToolTrace {
		if step.Tool != "delete_pod" || step.Error == "" {
			t.Fatalf("expected delete_pod rejection errors, got %+v", step)
		}
	}
	if turn.Load() != int32(llm.MaxToolTurns+1) {
		t.Fatalf("expected %d LLM turns (5 tools + 1 synth), got %d", llm.MaxToolTurns+1, turn.Load())
	}
}

func TestInvestigatorFallsBackWhenToolsUnsupported(t *testing.T) {
	var sawTools atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		if _, ok := req["tools"]; ok {
			sawTools.Store(true)
			http.Error(w, `{"error":"tools not supported"}`, http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "gpt-4o-mini",
			"choices": []map[string]any{{
				"message": map[string]any{
					"role":    "assistant",
					"content": `{"root_cause":"Single-shot fallback","confidence":0.88,"recommended_action":"rightsize-memory","summary":"tools unsupported fallback"}`,
				},
			}},
		})
	}))
	defer srv.Close()

	inv, err := llm.NewInvestigator(llm.Config{
		Endpoint:   srv.URL + "/v1/chat/completions",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewInvestigator: %v", err)
	}
	report, err := inv.Investigate(context.Background(), llm.InvestigationInput{
		Incident:     &domain.Incident{ID: "inc-fallback", Namespace: "payments", ResourceName: "checkout-api", SignalType: "OOMKilled"},
		ToolExecutor: &scriptedToolExecutor{},
	})
	if err != nil {
		t.Fatalf("Investigate: %v", err)
	}
	if !sawTools.Load() {
		t.Fatalf("expected first request to include tools")
	}
	if report.RecommendedAction != "rightsize-memory" {
		t.Fatalf("expected single-shot fallback action, got %+v", report)
	}
	if len(report.ToolTrace) != 0 {
		t.Fatalf("fallback path should not retain failed tool turns, got %+v", report.ToolTrace)
	}
}
