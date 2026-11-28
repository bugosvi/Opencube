package agent

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/explorer"
	"github.com/bugosvi/Opencube/internal/tunnel"
)

func writeServerWSFrame(w *bufio.Writer, opcode byte, payload []byte) error {
	var hdr []byte
	hdr = append(hdr, 0x80|(opcode&0x0f))
	n := len(payload)
	switch {
	case n <= 125:
		hdr = append(hdr, byte(n))
	case n <= 65535:
		hdr = append(hdr, 126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		hdr = append(hdr, ext[:]...)
	default:
		hdr = append(hdr, 127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, ext[:]...)
	}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if _, err := w.Write(payload); err != nil {
		return err
	}
	return w.Flush()
}

func startMockTunnelHub(t *testing.T, broker *tunnel.Broker, dropFirstStream bool) *httptest.Server {
	t.Helper()
	var streamCount atomic.Int32
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/agents/") && strings.HasSuffix(r.URL.Path, "/tunnel") {
			if r.Header.Get("Authorization") != "Bearer tok-agent-1" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			trimmed := strings.TrimPrefix(r.URL.Path, "/api/v1/agents/")
			clusterID := strings.TrimSuffix(trimmed, "/tunnel")

			if dropFirstStream && streamCount.Add(1) == 1 {
				http.Error(w, "temporary hub restart", http.StatusServiceUnavailable)
				return
			}

			flusher, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "no flusher", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			sess, unreg := broker.RegisterSession(clusterID, "agent-"+clusterID)
			defer unreg()

			fmt.Fprintf(w, "event: connected\ndata: {\"cluster_id\":%q}\n\n", clusterID)
			flusher.Flush()

			for {
				select {
				case <-r.Context().Done():
					return
				case <-sess.Done:
					return
				case req := <-sess.SendCh:
					raw, _ := json.Marshal(req)
					fmt.Fprintf(w, "event: request\ndata: %s\n\n", string(raw))
					flusher.Flush()
				}
			}
		}

		if r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/tunnel/responses/") {
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/agents/"), "/")
			clusterID := parts[0]
			var resp tunnel.Response
			if err := json.NewDecoder(r.Body).Decode(&resp); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			if err := broker.DeliverResponse(clusterID, resp); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}

		http.NotFound(w, r)
	}))
}

func waitTunnelConnected(t *testing.T, broker *tunnel.Broker, clusterID string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if broker.IsConnected(clusterID) {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for cluster %s tunnel connection", clusterID)
}

func TestTunnelClientProxiesK8sAndRedactsSecrets(t *testing.T) {
	var secretsQueries atomic.Int32
	var execQueries atomic.Int32

	kubeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer kube-tok" {
			http.Error(w, "missing kube bearer", http.StatusUnauthorized)
			return
		}
		if strings.Contains(r.URL.Path, "/secrets") {
			secretsQueries.Add(1)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch {
		case r.URL.Path == "/api/v1/nodes":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{
						"name":              "live-node-1",
						"creationTimestamp": "2026-11-20T00:00:00Z",
						"labels":            map[string]string{"node-role.kubernetes.io/control-plane": ""},
					},
					"status": map[string]any{
						"conditions": []map[string]string{{"type": "Ready", "status": "True"}},
						"addresses":  []map[string]string{{"type": "InternalIP", "address": "10.0.1.10"}},
						"capacity":   map[string]string{"cpu": "4000m", "memory": "16777216Ki"},
						"nodeInfo": map[string]string{
							"kubeletVersion":          "v1.31.4-live",
							"osImage":                 "Ubuntu 24.04",
							"containerRuntimeVersion": "containerd://1.7.23",
						},
					},
				}},
			})
		case r.URL.Path == "/api/v1/namespaces":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{"metadata": map[string]any{"name": "payments", "creationTimestamp": "2026-11-20T00:00:00Z"}, "status": map[string]string{"phase": "Active"}},
					{"metadata": map[string]any{"name": "kube-system", "creationTimestamp": "2026-11-20T00:00:00Z"}, "status": map[string]string{"phase": "Active"}},
				},
			})
		case r.URL.Path == "/apis/apps/v1/deployments":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"apiVersion": "apps/v1",
					"kind":       "Deployment",
					"metadata": map[string]any{
						"name":              "checkout-api",
						"namespace":         "payments",
						"creationTimestamp": "2026-11-20T00:00:00Z",
						"managedFields":     []map[string]any{{"manager": "argocd"}},
						"annotations": map[string]string{
							"kubectl.kubernetes.io/last-applied-configuration": `{"secret":"never-leak-last-applied"}`,
						},
					},
					"spec": map[string]any{
						"replicas": 2,
						"template": map[string]any{
							"spec": map[string]any{
								"containers": []map[string]any{{
									"name":  "checkout-api",
									"image": "ghcr.io/acme/checkout-api:v2.0.0",
									"env": []map[string]any{
										{"name": "LOG_LEVEL", "value": "info"},
										{"name": "AWS_SECRET_ACCESS_KEY", "value": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
										{"name": "DB_PASSWORD", "value": "super-secret-db-pass"},
										{"name": "SIGNING_KEY", "valueFrom": map[string]any{"secretKeyRef": map[string]string{"name": "checkout-sec", "key": "signing"}}},
									},
									"resources": map[string]any{
										"requests": map[string]string{"cpu": "250m"},
										"limits":   map[string]string{"memory": "512Mi"},
									},
								}},
							},
						},
					},
					"status": map[string]any{"readyReplicas": 2},
				}},
			})
		case r.URL.Path == "/apis/apps/v1/statefulsets" || r.URL.Path == "/apis/apps/v1/daemonsets":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
		case r.URL.Path == "/api/v1/pods":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{
						"name":            "checkout-api-abc12345-xyz99",
						"namespace":       "payments",
						"ownerReferences": []map[string]string{{"kind": "ReplicaSet", "name": "checkout-api-abc12345"}},
					},
					"spec": map[string]any{
						"nodeName": "live-node-1",
						"containers": []map[string]any{{
							"name":  "checkout-api",
							"image": "ghcr.io/acme/checkout-api:v2.0.0",
							"env": []map[string]any{
								{"name": "STRIPE_SECRET_KEY", "value": "sk_live_never_leave_cluster"},
							},
						}},
					},
					"status": map[string]any{
						"phase": "Running",
						"podIP": "10.244.0.15",
						"containerStatuses": []map[string]any{{
							"name":         "checkout-api",
							"ready":        true,
							"restartCount": 1,
						}},
					},
				}},
			})
		case r.URL.Path == "/api/v1/namespaces/payments/pods/checkout-api-abc12345-xyz99":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"spec": map[string]any{
					"containers": []map[string]any{{"name": "checkout-api"}},
				},
			})
		case r.URL.Path == "/api/v1/namespaces/payments/pods/checkout-api-abc12345-xyz99/log":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprintln(w, "2026-11-28T10:00:00Z INFO starting checkout-api")
			fmt.Fprintln(w, "2026-11-28T10:00:01Z ERROR OOMKilled threshold approaching")
			fmt.Fprintln(w, "2026-11-28T10:00:02Z WARN retrying payment settlement")
		case r.URL.Path == "/api/v1/services":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata": map[string]any{"name": "checkout-api", "namespace": "payments"},
					"spec": map[string]any{
						"type":      "ClusterIP",
						"clusterIP": "10.96.10.20",
						"ports":     []map[string]any{{"port": 8080, "protocol": "TCP"}},
						"selector":  map[string]string{"app": "checkout-api"},
					},
				}},
			})
		case r.URL.Path == "/api/v1/events":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"metadata":       map[string]any{"uid": "ev-live-1", "namespace": "payments"},
					"type":           "Warning",
					"reason":         "OOMKilling",
					"message":        "Memory cgroup out of memory",
					"count":          3,
					"lastTimestamp":  "2026-11-28T10:05:00Z",
					"involvedObject": map[string]string{"kind": "Pod", "name": "checkout-api-abc12345-xyz99", "namespace": "payments"},
					"source":         map[string]string{"component": "kubelet"},
				}},
			})
		case r.URL.Path == "/apis/apiextensions.k8s.io/v1/customresourcedefinitions":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": "guardrailpolicies.opencube.io"},
						"spec": map[string]any{
							"group": "opencube.io",
							"scope": "Namespaced",
							"names": map[string]any{"plural": "guardrailpolicies", "kind": "GuardrailPolicy", "shortNames": []string{"ocgp"}},
							"versions": []map[string]any{
								{"name": "v1alpha1", "served": true, "storage": true},
							},
						},
					},
					{
						"metadata": map[string]any{"name": "secrets.core"},
						"spec": map[string]any{
							"group": "",
							"scope": "Namespaced",
							"names": map[string]any{"plural": "secrets", "kind": "Secret"},
							"versions": []map[string]any{
								{"name": "v1", "served": true, "storage": true},
							},
						},
					},
				},
			})
		case r.URL.Path == "/apis/opencube.io/v1alpha1/guardrailpolicies":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"apiVersion": "opencube.io/v1alpha1",
					"kind":       "GuardrailPolicy",
					"metadata":   map[string]any{"name": "prod-propose", "namespace": "opencube-system", "managedFields": []any{map[string]any{"manager": "ctrl"}}},
					"status":     map[string]any{"state": "active"},
				}},
			})
		case r.URL.Path == "/api/v1/namespaces/payments/pods/checkout-api-abc12345-xyz99/exec":
			execQueries.Add(1)
			// Real RFC 6455 WebSocket v5.channel.k8s.io server response!
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			key := r.Header.Get("Sec-WebSocket-Key")
			h := sha1.New()
			_, _ = h.Write([]byte(key + wsRFC6455GUID))
			accept := base64.StdEncoding.EncodeToString(h.Sum(nil))
			fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: v5.channel.k8s.io\r\n\r\n", accept)
			_ = rw.Flush()

			cmdArgs := r.URL.Query()["command"]
			if len(cmdArgs) > 0 && cmdArgs[0] == "env" {
				_ = writeServerWSFrame(rw.Writer, 0x2, append([]byte{1}, []byte("POD_NAME=checkout-api\nAWS_SECRET_ACCESS_KEY=AKIA_REAL_SECRET\n")...))
			} else {
				_ = writeServerWSFrame(rw.Writer, 0x2, append([]byte{1}, []byte("nonroot-live\n")...))
			}
			_ = writeServerWSFrame(rw.Writer, 0x2, append([]byte{3}, []byte(`{"status":"Success"}`)...))
			_ = writeServerWSFrame(rw.Writer, 0x8, nil)
		default:
			http.NotFound(w, r)
		}
	}))
	defer kubeSrv.Close()

	broker := tunnel.NewBroker(tunnel.BrokerOptions{DefaultCallTimeout: 3 * time.Second})
	// dropFirstStream=true tests automatic exponential-backoff reconnect!
	hubSrv := startMockTunnelHub(t, broker, true)
	defer hubSrv.Close()

	rt := NewRuntime(Config{
		HubURL:           hubSrv.URL,
		ClusterID:        "cls-live-1",
		AgentToken:       "tok-agent-1",
		KubeAPIURL:       kubeSrv.URL,
		KubeBearerTok:    "kube-tok",
		HTTPClient:       hubSrv.Client(),
		KubeHTTPClient:   kubeSrv.Client(),
		TunnelMaxBackoff: 500 * time.Millisecond,
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.RunTunnel(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	waitTunnelConnected(t, broker, "cls-live-1")

	// 1. list_nodes
	resp, err := broker.Call(ctx, "cls-live-1", tunnel.OpListNodes, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("list_nodes failed: err=%v resp=%+v", err, resp)
	}
	var nodes []explorer.NodeInfo
	if err := json.Unmarshal(resp.Payload, &nodes); err != nil || len(nodes) != 1 || nodes[0].Name != "live-node-1" || nodes[0].CPUCapacity != 4 || nodes[0].MemCapacityGiB != 16 {
		t.Fatalf("unexpected nodes: err=%v nodes=%+v", err, nodes)
	}

	// 2. list_workloads -> verify mandatory secret redaction inside agent!
	resp, err = broker.Call(ctx, "cls-live-1", tunnel.OpListWorkloads, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("list_workloads failed: err=%v resp=%+v", err, resp)
	}
	var wv explorer.WorkloadsView
	if err := json.Unmarshal(resp.Payload, &wv); err != nil || len(wv.Deployments) != 1 || len(wv.Pods) != 1 {
		t.Fatalf("unexpected workloads: err=%v wv=%+v", err, wv)
	}
	depYAML := wv.Deployments[0].ManifestYAML
	podYAML := wv.Pods[0].ManifestYAML
	for _, secret := range []string{"wJalrXUtnFEMI", "super-secret-db-pass", "never-leak-last-applied", "sk_live_never_leave_cluster", "managedFields"} {
		if strings.Contains(depYAML, secret) || strings.Contains(podYAML, secret) {
			t.Fatalf("secret or managedFields leaked in workload manifest (%q):\ndep:\n%s\npod:\n%s", secret, depYAML, podYAML)
		}
	}
	if !strings.Contains(depYAML, "[REDACTED]") || !strings.Contains(depYAML, "secretKeyRef") || !strings.Contains(depYAML, "LOG_LEVEL") {
		t.Fatalf("expected [REDACTED], secretKeyRef, and LOG_LEVEL preserved:\n%s", depYAML)
	}

	// 3. list_crd_instances: allowed CRD works, core v1 secrets blocked
	resp, err = broker.Call(ctx, "cls-live-1", tunnel.OpListCRDInstances, map[string]string{"crd_name": "guardrailpolicies.opencube.io"})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("list_crd_instances guardrailpolicies failed: err=%v resp=%+v", err, resp)
	}
	var crdRes explorer.CRDInstancesResponse
	if err := json.Unmarshal(resp.Payload, &crdRes); err != nil || len(crdRes.Instances) != 1 || strings.Contains(crdRes.Instances[0].ManifestYAML, "managedFields") {
		t.Fatalf("unexpected CRD instances: err=%v res=%+v", err, crdRes)
	}

	resp, err = broker.Call(ctx, "cls-live-1", tunnel.OpListCRDInstances, map[string]string{"crd_name": "secrets.core"})
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 blocking core v1 secrets CRD, got err=%v resp=%+v", err, resp)
	}

	// 4. pod_logs with search filter and tail clamping
	resp, err = broker.Call(ctx, "cls-live-1", tunnel.OpPodLogs, map[string]string{
		"namespace":  "payments",
		"pod":        "checkout-api-abc12345-xyz99",
		"tail":       "50",
		"search":     "oomkilled",
		"timestamps": "true",
	})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("pod_logs failed: err=%v resp=%+v", err, resp)
	}
	var logsRes explorer.PodLogsResponse
	if err := json.Unmarshal(resp.Payload, &logsRes); err != nil || len(logsRes.Lines) != 1 || logsRes.Lines[0].Level != "ERROR" {
		t.Fatalf("unexpected pod logs: err=%v res=%+v", err, logsRes)
	}

	// 5. pod_exec via WebSocket v5.channel.k8s.io + env secret scrubbing
	resp, err = broker.Call(ctx, "cls-live-1", tunnel.OpPodExec, map[string]string{
		"namespace": "payments",
		"pod":       "checkout-api-abc12345-xyz99",
		"command":   "whoami",
	})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("pod_exec whoami failed: err=%v resp=%+v", err, resp)
	}
	var execRes explorer.PodExecResponse
	if err := json.Unmarshal(resp.Payload, &execRes); err != nil || !execRes.Allowed || execRes.ExitCode != 0 || strings.TrimSpace(execRes.Stdout) != "nonroot-live" {
		t.Fatalf("unexpected pod_exec whoami: err=%v res=%+v", err, execRes)
	}

	resp, err = broker.Call(ctx, "cls-live-1", tunnel.OpPodExec, map[string]string{
		"namespace": "payments",
		"pod":       "checkout-api-abc12345-xyz99",
		"command":   "env",
	})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("pod_exec env failed: err=%v resp=%+v", err, resp)
	}
	var envRes explorer.PodExecResponse
	if err := json.Unmarshal(resp.Payload, &envRes); err != nil || strings.Contains(envRes.Stdout, "AKIA_REAL_SECRET") || !strings.Contains(envRes.Stdout, "AWS_SECRET_ACCESS_KEY=[REDACTED]") {
		t.Fatalf("expected live env output to scrub secret, got: %+v", envRes)
	}

	if secretsQueries.Load() != 0 {
		t.Fatalf("agent must NEVER query /secrets, saw %d calls", secretsQueries.Load())
	}
	if execQueries.Load() != 2 {
		t.Fatalf("expected 2 live WS exec calls, got %d", execQueries.Load())
	}
}

func TestTunnelClientDefenseInDepthBlocksDisallowedPodExec(t *testing.T) {
	var kubeCalls atomic.Int32
	kubeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kubeCalls.Add(1)
		http.Error(w, "should never be called", http.StatusInternalServerError)
	}))
	defer kubeSrv.Close()

	broker := tunnel.NewBroker(tunnel.BrokerOptions{DefaultCallTimeout: 3 * time.Second})
	hubSrv := startMockTunnelHub(t, broker, false)
	defer hubSrv.Close()

	rt := NewRuntime(Config{
		HubURL:         hubSrv.URL,
		ClusterID:      "cls-def-1",
		AgentToken:     "tok-agent-1",
		KubeAPIURL:     kubeSrv.URL,
		HTTPClient:     hubSrv.Client(),
		KubeHTTPClient: kubeSrv.Client(),
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.RunTunnel(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	waitTunnelConnected(t, broker, "cls-def-1")

	// Simulate compromised Hub dispatching forbidden commands directly to the agent tunnel.
	forbiddenCmds := []string{
		"cat /var/run/secrets/kubernetes.io/serviceaccount/token",
		"sh -c id",
		"rm -rf /tmp",
		"whoami && id",
		"printenv AWS_SECRET_ACCESS_KEY",
		"curl http://169.254.169.254/latest/meta-data/",
	}

	for _, cmd := range forbiddenCmds {
		resp, err := broker.Call(ctx, "cls-def-1", tunnel.OpPodExec, map[string]string{
			"namespace": "payments",
			"pod":       "checkout-api-abc12345-xyz99",
			"command":   cmd,
		})
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("expected agent defense-in-depth deny response for %q, got err=%v resp=%+v", cmd, err, resp)
		}
		var execRes explorer.PodExecResponse
		if err := json.Unmarshal(resp.Payload, &execRes); err != nil {
			t.Fatalf("unmarshal deny response for %q: %v", cmd, err)
		}
		if execRes.Allowed || execRes.ExitCode != 126 || execRes.GuardrailEffect != domain.PolicyEffectDeny {
			t.Fatalf("expected agent to deny %q with exit_code 126, got %+v", cmd, execRes)
		}
	}

	if kubeCalls.Load() != 0 {
		t.Fatalf("expected ZERO KubeAPI calls for disallowed pod_exec commands, saw %d", kubeCalls.Load())
	}
}
