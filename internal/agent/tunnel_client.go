package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/explorer"
	"github.com/bugosvi/Opencube/internal/guardrails"
	"github.com/bugosvi/Opencube/internal/sidecar"
	"github.com/bugosvi/Opencube/internal/tunnel"
)

const (
	defaultTunnelMaxBackoff  = 30 * time.Second
	defaultTunnelInitBackoff = 250 * time.Millisecond
	defaultTunnelIdleTimeout = 60 * time.Second
	defaultTunnelConcurrency = 16
	maxPodLogsReadBytes      = 2 << 20   // 2 MiB cap for pod_logs
	maxPodExecOutputBytes    = 256 << 10 // 256 KiB cap for pod_exec stdout/stderr
	maxTunnelResponseBytes   = 4 << 20   // 4 MiB response cap matching Hub
	wsRFC6455GUID            = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

// RunTunnel maintains an outbound-only HTTP/SSE reverse control tunnel to the OpenCube Hub,
// auto-reconnecting with exponential backoff until ctx is cancelled.
func (rt *Runtime) RunTunnel(ctx context.Context) {
	maxBackoff := rt.cfg.TunnelMaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = defaultTunnelMaxBackoff
	}
	backoff := defaultTunnelInitBackoff
	if backoff > maxBackoff {
		backoff = maxBackoff
	}

	for {
		if ctx.Err() != nil {
			return
		}
		connected, err := rt.runTunnelSession(ctx)
		if ctx.Err() != nil {
			return
		}
		if connected {
			backoff = defaultTunnelInitBackoff
		}
		if err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("opencube-agent: reverse tunnel disconnected (%v); reconnecting in %s", err, backoff)
		}

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (rt *Runtime) streamingHTTPClient() *http.Client {
	if rt.hubClient == nil {
		return &http.Client{Timeout: 0}
	}
	return &http.Client{
		Transport: rt.hubClient.Transport,
		Timeout:   0,
	}
}

func (rt *Runtime) runTunnelSession(ctx context.Context) (bool, error) {
	bearer, err := rt.resolveBearerToken(ctx)
	if err != nil {
		return false, err
	}

	idleTimeout := rt.cfg.TunnelIdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = defaultTunnelIdleTimeout
	}

	streamCtx, streamCancel := context.WithCancel(ctx)
	defer streamCancel()

	endpoint := strings.TrimRight(rt.cfg.HubURL, "/") + "/api/v1/agents/" + url.PathEscape(rt.cfg.ClusterID) + "/tunnel"
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Authorization", "Bearer "+bearer)
	if rt.cfg.AgentID != "" {
		req.Header.Set("X-OpenCube-Agent-ID", rt.cfg.AgentID)
	}

	resp, err := rt.streamingHTTPClient().Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return false, fmt.Errorf("tunnel connect status %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}

	// Idle watchdog cancels the SSE stream if the Hub goes silent beyond idleTimeout.
	watchdog := time.AfterFunc(idleTimeout, func() {
		streamCancel()
	})
	defer watchdog.Stop()

	conc := rt.cfg.TunnelConcurrency
	if conc <= 0 {
		conc = defaultTunnelConcurrency
	}
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	defer wg.Wait()

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64<<10), maxTunnelResponseBytes)

	var eventType string
	var dataLines []string

	dispatchEvent := func() {
		if len(dataLines) == 0 {
			eventType = ""
			return
		}
		payload := strings.Join(dataLines, "\n")
		ev := eventType
		eventType = ""
		dataLines = dataLines[:0]

		if ev != "" && ev != "request" && ev != "message" {
			return
		}
		var treq tunnel.Request
		if err := json.Unmarshal([]byte(payload), &treq); err != nil {
			log.Printf("opencube-agent: invalid tunnel request frame: %v", err)
			return
		}
		if strings.TrimSpace(treq.RequestID) == "" || strings.TrimSpace(treq.Op) == "" {
			return
		}

		select {
		case sem <- struct{}{}:
		default:
			// Never block scanner.Scan() on a saturated worker pool; fast-fail so SSE keepalives
			// continue resetting the idle watchdog.
			go func(r tunnel.Request) {
				busyResp := tunnel.Response{
					RequestID:   r.RequestID,
					ClusterID:   rt.cfg.ClusterID,
					StatusCode:  http.StatusServiceUnavailable,
					Error:       "agent tunnel worker pool saturated; retry shortly",
					CompletedAt: time.Now().UTC(),
				}
				postCtx, postCancel := context.WithTimeout(ctx, 3*time.Second)
				defer postCancel()
				_ = rt.postTunnelResponse(postCtx, r.RequestID, busyResp)
			}(treq)
			return
		}
		wg.Add(1)
		go func(r tunnel.Request) {
			defer wg.Done()
			defer func() { <-sem }()

			reqCtx := streamCtx
			var cancel context.CancelFunc
			if !r.DeadlineUTC.IsZero() {
				rem := time.Until(r.DeadlineUTC)
				if rem <= 0 {
					rem = 100 * time.Millisecond
				}
				if rem > 30*time.Second {
					rem = 30 * time.Second
				}
				reqCtx, cancel = context.WithTimeout(streamCtx, rem)
			} else {
				reqCtx, cancel = context.WithTimeout(streamCtx, 10*time.Second)
			}
			defer cancel()

			tresp := rt.handleTunnelRequest(reqCtx, r)
			if ctx.Err() != nil {
				return
			}
			postCtx, postCancel := context.WithTimeout(ctx, 5*time.Second)
			defer postCancel()
			if err := rt.postTunnelResponse(postCtx, r.RequestID, tresp); err != nil && ctx.Err() == nil {
				log.Printf("opencube-agent: failed posting tunnel response %s (%s): %v", r.RequestID, r.Op, err)
			}
		}(treq)
	}

	for scanner.Scan() {
		watchdog.Reset(idleTimeout)
		line := scanner.Text()
		if line == "" {
			dispatchEvent()
			continue
		}
		if strings.HasPrefix(line, ":") {
			// SSE keepalive comment
			continue
		}
		if strings.HasPrefix(line, "event:") {
			eventType = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			continue
		}
		if strings.HasPrefix(line, "data:") {
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	if err := scanner.Err(); err != nil && ctx.Err() == nil {
		return true, err
	}
	return true, io.EOF
}

func (rt *Runtime) postTunnelResponse(ctx context.Context, reqID string, resp tunnel.Response) error {
	resp.RequestID = reqID
	resp.ClusterID = rt.cfg.ClusterID
	if resp.CompletedAt.IsZero() {
		resp.CompletedAt = time.Now().UTC()
	}

	raw, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	if len(raw) > maxTunnelResponseBytes-1024 {
		fallback := tunnel.Response{
			RequestID:   reqID,
			ClusterID:   rt.cfg.ClusterID,
			StatusCode:  http.StatusRequestEntityTooLarge,
			Error:       "tunnel response payload exceeded 4 MiB safety cap",
			CompletedAt: time.Now().UTC(),
		}
		raw, _ = json.Marshal(fallback)
	}

	bearer, err := rt.resolveBearerToken(ctx)
	if err != nil {
		return err
	}
	endpoint := strings.TrimRight(rt.cfg.HubURL, "/") + "/api/v1/agents/" + url.PathEscape(rt.cfg.ClusterID) + "/tunnel/responses/" + url.PathEscape(reqID)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+bearer)

	httpResp, err := rt.hubClient.Do(httpReq)
	if err != nil {
		return err
	}
	defer httpResp.Body.Close()
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(httpResp.Body, 512))
		return fmt.Errorf("hub tunnel response status %d: %s", httpResp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (rt *Runtime) handleTunnelRequest(ctx context.Context, req tunnel.Request) tunnel.Response {
	now := time.Now().UTC()
	mkErr := func(code int, msg string) tunnel.Response {
		return tunnel.Response{
			RequestID:   req.RequestID,
			ClusterID:   rt.cfg.ClusterID,
			StatusCode:  code,
			Error:       msg,
			CompletedAt: time.Now().UTC(),
		}
	}
	mkOK := func(payload any) tunnel.Response {
		raw, err := json.Marshal(payload)
		if err != nil {
			return mkErr(http.StatusInternalServerError, fmt.Sprintf("marshal response: %v", err))
		}
		return tunnel.Response{
			RequestID:   req.RequestID,
			ClusterID:   rt.cfg.ClusterID,
			StatusCode:  http.StatusOK,
			Payload:     raw,
			CompletedAt: time.Now().UTC(),
		}
	}

	// Defense-in-depth for pod_exec runs BEFORE checking KubeAPIURL or touching K8s!
	if req.Op == tunnel.OpPodExec {
		return rt.handleTunnelPodExec(ctx, req, now)
	}

	if strings.TrimSpace(rt.cfg.KubeAPIURL) == "" {
		return mkErr(http.StatusServiceUnavailable, "agent kube-api-url is not configured")
	}

	switch req.Op {
	case tunnel.OpListNodes:
		nodes, code, err := rt.k8sListNodes(ctx, now)
		if err != nil {
			return mkErr(code, err.Error())
		}
		return mkOK(nodes)

	case tunnel.OpListNamespaces:
		nsList, code, err := rt.k8sListNamespaces(ctx, now)
		if err != nil {
			return mkErr(code, err.Error())
		}
		return mkOK(nsList)

	case tunnel.OpListWorkloads:
		wv, code, err := rt.k8sListWorkloads(ctx, now, req.Params["namespace"])
		if err != nil {
			return mkErr(code, err.Error())
		}
		return mkOK(wv)

	case tunnel.OpListServices:
		svcs, code, err := rt.k8sListServices(ctx, now)
		if err != nil {
			return mkErr(code, err.Error())
		}
		return mkOK(svcs)

	case tunnel.OpListEvents:
		evts, code, err := rt.k8sListEvents(ctx, now)
		if err != nil {
			return mkErr(code, err.Error())
		}
		return mkOK(evts)

	case tunnel.OpListCRDs:
		crds, code, err := rt.k8sListCRDs(ctx)
		if err != nil {
			return mkErr(code, err.Error())
		}
		return mkOK(crds)

	case tunnel.OpListCRDInstances:
		res, code, err := rt.k8sListCRDInstances(ctx, now, req.Params["crd_name"])
		if err != nil {
			return mkErr(code, err.Error())
		}
		return mkOK(res)

	case tunnel.OpPodLogs:
		res, code, err := rt.k8sPodLogs(ctx, req.Params)
		if err != nil {
			return mkErr(code, err.Error())
		}
		return mkOK(res)

	default:
		return mkErr(http.StatusBadRequest, fmt.Sprintf("unsupported tunnel operation %q", req.Op))
	}
}

func (rt *Runtime) getKubeWithStatus(ctx context.Context, apiPath string, maxBytes int64) ([]byte, int, error) {
	if maxBytes <= 0 {
		maxBytes = 8 << 20
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(rt.cfg.KubeAPIURL, "/")+apiPath, nil)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	if tok := rt.kubeBearerToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := rt.kubeClient.Do(req)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return body, resp.StatusCode, fmt.Errorf("kube api %s returned HTTP %d", apiPath, resp.StatusCode)
	}
	return body, resp.StatusCode, nil
}

// --- K8s Quantity & Timestamp Parsers ---

func parseK8sTime(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func parseK8sCPUCores(qty string) int {
	q := strings.TrimSpace(qty)
	if q == "" {
		return 0
	}
	if strings.HasSuffix(q, "m") {
		v, err := strconv.ParseFloat(strings.TrimSuffix(q, "m"), 64)
		if err != nil || v <= 0 {
			return 0
		}
		cores := int(math.Ceil(v / 1000.0))
		if cores < 1 {
			cores = 1
		}
		return cores
	}
	v, err := strconv.ParseFloat(q, 64)
	if err != nil || v <= 0 {
		return 0
	}
	return int(math.Round(v))
}

func parseK8sMemoryGiB(qty string) int {
	q := strings.TrimSpace(qty)
	if q == "" {
		return 0
	}
	type unit struct {
		suffix string
		factor float64 // multiplier to bytes
	}
	units := []unit{
		{"Ki", 1024},
		{"Mi", 1024 * 1024},
		{"Gi", 1024 * 1024 * 1024},
		{"Ti", 1024 * 1024 * 1024 * 1024},
		{"K", 1e3},
		{"M", 1e6},
		{"G", 1e9},
		{"T", 1e12},
	}
	for _, u := range units {
		if strings.HasSuffix(q, u.suffix) {
			v, err := strconv.ParseFloat(strings.TrimSuffix(q, u.suffix), 64)
			if err != nil || v <= 0 {
				return 0
			}
			gib := (v * u.factor) / (1024 * 1024 * 1024)
			res := int(math.Round(gib))
			if res < 1 && v > 0 {
				res = 1
			}
			return res
		}
	}
	v, err := strconv.ParseFloat(q, 64)
	if err != nil || v <= 0 {
		return 0
	}
	res := int(math.Round(v / (1024 * 1024 * 1024)))
	if res < 1 {
		res = 1
	}
	return res
}

// --- Real K8s API Operations ---

func (rt *Runtime) k8sListNodes(ctx context.Context, now time.Time) ([]explorer.NodeInfo, int, error) {
	body, code, err := rt.getKubeWithStatus(ctx, "/api/v1/nodes", 8<<20)
	if err != nil {
		return nil, code, err
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name              string            `json:"name"`
				CreationTimestamp string            `json:"creationTimestamp"`
				Labels            map[string]string `json:"labels"`
			} `json:"metadata"`
			Status struct {
				Conditions []struct {
					Type   string `json:"type"`
					Status string `json:"status"`
				} `json:"conditions"`
				Addresses []struct {
					Type    string `json:"type"`
					Address string `json:"address"`
				} `json:"addresses"`
				Capacity map[string]string `json:"capacity"`
				NodeInfo struct {
					KubeletVersion          string `json:"kubeletVersion"`
					OSImage                 string `json:"osImage"`
					ContainerRuntimeVersion string `json:"containerRuntimeVersion"`
				} `json:"nodeInfo"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("parse k8s nodes: %w", err)
	}

	out := make([]explorer.NodeInfo, 0, len(list.Items))
	for _, item := range list.Items {
		status := "NotReady"
		for _, c := range item.Status.Conditions {
			if c.Type == "Ready" {
				if c.Status == "True" {
					status = "Ready"
				}
				break
			}
		}
		var roles []string
		for k := range item.Metadata.Labels {
			if strings.HasPrefix(k, "node-role.kubernetes.io/") {
				role := strings.TrimPrefix(k, "node-role.kubernetes.io/")
				if role != "" {
					roles = append(roles, role)
				}
			}
		}
		sort.Strings(roles)
		if len(roles) == 0 {
			roles = []string{"worker"}
		}
		internalIP := ""
		for _, addr := range item.Status.Addresses {
			if addr.Type == "InternalIP" {
				internalIP = addr.Address
				break
			}
		}
		cpuCap := parseK8sCPUCores(item.Status.Capacity["cpu"])
		memGiB := parseK8sMemoryGiB(item.Status.Capacity["memory"])
		memCapStr := item.Status.Capacity["memory"]
		if memGiB > 0 {
			memCapStr = fmt.Sprintf("%dGi", memGiB)
		}
		out = append(out, explorer.NodeInfo{
			Name:             item.Metadata.Name,
			Status:           status,
			Roles:            roles,
			Version:          item.Status.NodeInfo.KubeletVersion,
			OSImage:          item.Status.NodeInfo.OSImage,
			ContainerRuntime: item.Status.NodeInfo.ContainerRuntimeVersion,
			CPUCapacity:      cpuCap,
			MemCapacity:      memCapStr,
			MemCapacityGiB:   memGiB,
			Age:              explorer.FormatAge(now, parseK8sTime(item.Metadata.CreationTimestamp)),
			InternalIP:       internalIP,
		})
	}
	return out, http.StatusOK, nil
}

func (rt *Runtime) k8sListNamespaces(ctx context.Context, now time.Time) ([]explorer.NamespaceInfo, int, error) {
	body, code, err := rt.getKubeWithStatus(ctx, "/api/v1/namespaces", 8<<20)
	if err != nil {
		return nil, code, err
	}
	var nsList struct {
		Items []struct {
			Metadata struct {
				Name              string            `json:"name"`
				CreationTimestamp string            `json:"creationTimestamp"`
				Labels            map[string]string `json:"labels"`
			} `json:"metadata"`
			Status struct {
				Phase string `json:"phase"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &nsList); err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("parse k8s namespaces: %w", err)
	}

	podCounts := make(map[string]int)
	if podBody, _, perr := rt.getKubeWithStatus(ctx, "/api/v1/pods", 8<<20); perr == nil {
		var pl struct {
			Items []struct {
				Metadata struct {
					Namespace string `json:"namespace"`
				} `json:"metadata"`
			} `json:"items"`
		}
		if json.Unmarshal(podBody, &pl) == nil {
			for _, p := range pl.Items {
				podCounts[p.Metadata.Namespace]++
			}
		}
	}

	depCounts := make(map[string]int)
	if depBody, _, derr := rt.getKubeWithStatus(ctx, "/apis/apps/v1/deployments", 8<<20); derr == nil {
		var dl struct {
			Items []struct {
				Metadata struct {
					Namespace string `json:"namespace"`
				} `json:"metadata"`
			} `json:"items"`
		}
		if json.Unmarshal(depBody, &dl) == nil {
			for _, d := range dl.Items {
				depCounts[d.Metadata.Namespace]++
			}
		}
	}

	out := make([]explorer.NamespaceInfo, 0, len(nsList.Items))
	for _, item := range nsList.Items {
		name := item.Metadata.Name
		phase := item.Status.Phase
		if phase == "" {
			phase = "Active"
		}
		protected := guardrails.DefaultProtectedNamespaces[name]
		reason := ""
		if protected {
			reason = "System namespace protected by OpenCube Guardrails (live & unallowlisted mutations blocked)"
		}
		out = append(out, explorer.NamespaceInfo{
			Name:             name,
			Status:           phase,
			Protected:        protected,
			ProtectionReason: reason,
			DeploymentCount:  depCounts[name],
			PodCount:         podCounts[name],
			Age:              explorer.FormatAge(now, parseK8sTime(item.Metadata.CreationTimestamp)),
			Labels:           item.Metadata.Labels,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, http.StatusOK, nil
}

func (rt *Runtime) k8sListWorkloads(ctx context.Context, now time.Time, namespace string) (*explorer.WorkloadsView, int, error) {
	ns := strings.TrimSpace(namespace)
	if ns != "" {
		if err := domain.ValidateDNS1123Label(ns); err != nil {
			return nil, http.StatusBadRequest, fmt.Errorf("invalid namespace: %w", err)
		}
	}

	nsPath := func(groupPrefix, plural string) string {
		if ns != "" {
			return fmt.Sprintf("%s/namespaces/%s/%s", groupPrefix, url.PathEscape(ns), plural)
		}
		return fmt.Sprintf("%s/%s", groupPrefix, plural)
	}

	deployments := make([]explorer.WorkloadDeployment, 0)
	pods := make([]explorer.WorkloadPod, 0)

	type workloadEndpoint struct {
		kind string
		path string
	}
	endpoints := []workloadEndpoint{
		{kind: "Deployment", path: nsPath("/apis/apps/v1", "deployments")},
		{kind: "StatefulSet", path: nsPath("/apis/apps/v1", "statefulsets")},
		{kind: "DaemonSet", path: nsPath("/apis/apps/v1", "daemonsets")},
	}

	var anySucceeded bool
	var lastCode int
	var lastErr error

	for _, ep := range endpoints {
		body, code, err := rt.getKubeWithStatus(ctx, ep.path, 8<<20)
		if err != nil {
			lastCode, lastErr = code, err
			continue
		}
		anySucceeded = true
		var rawList struct {
			Items []json.RawMessage `json:"items"`
		}
		if err := json.Unmarshal(body, &rawList); err != nil {
			continue
		}
		for _, rawItem := range rawList.Items {
			var doc map[string]any
			if err := json.Unmarshal(rawItem, &doc); err != nil || doc == nil {
				continue
			}
			// MANDATORY IN-CLUSTER REDACTION before manifest leaves spoke cluster.
			if _, hasAPIVer := doc["apiVersion"]; !hasAPIVer {
				doc["apiVersion"] = "apps/v1"
			}
			if _, hasKind := doc["kind"]; !hasKind {
				doc["kind"] = ep.kind
			}
			explorer.SanitizeWorkloadManifestDoc(doc)
			sanitizedYAML := explorer.MarshalYAMLString(doc)

			meta, _ := doc["metadata"].(map[string]any)
			spec, _ := doc["spec"].(map[string]any)
			statusMap, _ := doc["status"].(map[string]any)

			name := mapStr(meta, "name")
			wNS := mapStr(meta, "namespace")
			age := explorer.FormatAge(now, parseK8sTime(mapStr(meta, "creationTimestamp")))

			desired := mapInt(spec, "replicas")
			ready := mapInt(statusMap, "readyReplicas")
			if ep.kind == "DaemonSet" {
				desired = mapInt(statusMap, "desiredNumberScheduled")
				ready = mapInt(statusMap, "numberReady")
			}
			if desired == 0 && ep.kind != "DaemonSet" {
				if _, set := spec["replicas"]; !set {
					desired = 1
				}
			}

			var ctrs []string
			var primaryImg, cpuReq, memLim string
			hasSidecar := false
			if tmpl, ok := spec["template"].(map[string]any); ok {
				if pSpec, ok := tmpl["spec"].(map[string]any); ok {
					ctrs, primaryImg, cpuReq, memLim, hasSidecar = extractPodSpecSummary(pSpec)
				}
			}

			wStatus := "Running"
			if desired > 0 && ready < desired {
				wStatus = "Degraded"
			} else if desired == 0 {
				wStatus = "ScaledToZero"
			}

			deployments = append(deployments, explorer.WorkloadDeployment{
				Name:            name,
				Namespace:       wNS,
				Kind:            ep.kind,
				Status:          wStatus,
				ReadyReplicas:   ready,
				DesiredReplicas: desired,
				Ready:           fmt.Sprintf("%d/%d", ready, desired),
				Image:           primaryImg,
				Containers:      ctrs,
				CPURequest:      cpuReq,
				MemoryLimit:     memLim,
				Age:             age,
				HasSidecar:      hasSidecar,
				Source:          "live-k8s",
				ManifestYAML:    sanitizedYAML,
			})
		}
	}

	podBody, podCode, podErr := rt.getKubeWithStatus(ctx, nsPath("/api/v1", "pods"), 8<<20)
	if podErr == nil {
		anySucceeded = true
		var rawList struct {
			Items []json.RawMessage `json:"items"`
		}
		if json.Unmarshal(podBody, &rawList) == nil {
			for _, rawItem := range rawList.Items {
				var doc map[string]any
				if err := json.Unmarshal(rawItem, &doc); err != nil || doc == nil {
					continue
				}
				if _, hasAPIVer := doc["apiVersion"]; !hasAPIVer {
					doc["apiVersion"] = "v1"
				}
				if _, hasKind := doc["kind"]; !hasKind {
					doc["kind"] = "Pod"
				}
				// MANDATORY IN-CLUSTER REDACTION before manifest leaves spoke cluster.
				explorer.SanitizeWorkloadManifestDoc(doc)
				sanitizedYAML := explorer.MarshalYAMLString(doc)

				meta, _ := doc["metadata"].(map[string]any)
				spec, _ := doc["spec"].(map[string]any)
				statusMap, _ := doc["status"].(map[string]any)

				podName := mapStr(meta, "name")
				podNS := mapStr(meta, "namespace")
				age := explorer.FormatAge(now, parseK8sTime(mapStr(meta, "creationTimestamp")))

				ctrs, primaryImg, _, _, hasSidecar := extractPodSpecSummary(spec)

				wlName := podName
				wlKind := "Pod"
				if owners, ok := meta["ownerReferences"].([]any); ok && len(owners) > 0 {
					if om, ok := owners[0].(map[string]any); ok {
						if k := mapStr(om, "kind"); k != "" {
							wlKind = k
						}
						if n := mapStr(om, "name"); n != "" {
							wlName = n
							if wlKind == "ReplicaSet" {
								if dash := strings.LastIndexByte(n, '-'); dash > 0 {
									wlName = n[:dash]
									wlKind = "Deployment"
								}
							}
						}
					}
				}

				phase := mapStr(statusMap, "phase")
				if phase == "" {
					phase = "Unknown"
				}
				podStatus := phase
				readyCtrs := 0
				totalCtrs := len(ctrs)
				restarts := 0
				if cStatuses, ok := statusMap["containerStatuses"].([]any); ok {
					if totalCtrs == 0 {
						totalCtrs = len(cStatuses)
					}
					for _, cs := range cStatuses {
						cm, ok := cs.(map[string]any)
						if !ok {
							continue
						}
						if r, _ := cm["ready"].(bool); r {
							readyCtrs++
						}
						restarts += mapInt(cm, "restartCount")
						if st, ok := cm["state"].(map[string]any); ok {
							if wait, ok := st["waiting"].(map[string]any); ok {
								if reason := mapStr(wait, "reason"); reason != "" {
									podStatus = reason
								}
							} else if term, ok := st["terminated"].(map[string]any); ok {
								if reason := mapStr(term, "reason"); reason != "" {
									podStatus = reason
								}
							}
						}
					}
				}

				pods = append(pods, explorer.WorkloadPod{
					Name:            podName,
					Namespace:       podNS,
					WorkloadName:    wlName,
					WorkloadKind:    wlKind,
					Status:          podStatus,
					ReadyReplicas:   fmt.Sprintf("%d/%d", readyCtrs, totalCtrs),
					ReadyContainers: readyCtrs,
					TotalContainers: totalCtrs,
					Image:           primaryImg,
					Containers:      ctrs,
					Restarts:        restarts,
					Node:            mapStr(spec, "nodeName"),
					IP:              mapStr(statusMap, "podIP"),
					Age:             age,
					HasSidecar:      hasSidecar,
					ManifestYAML:    sanitizedYAML,
				})
			}
		}
	} else {
		lastCode, lastErr = podCode, podErr
	}

	if !anySucceeded && lastErr != nil {
		return nil, lastCode, lastErr
	}

	// Link primary pod and aggregate restarts onto deployments.
	for i := range deployments {
		dep := &deployments[i]
		for _, p := range pods {
			if p.Namespace == dep.Namespace && p.WorkloadName == dep.Name {
				if dep.PrimaryPod == "" {
					dep.PrimaryPod = p.Name
				}
				dep.Restarts += p.Restarts
			}
		}
	}

	return &explorer.WorkloadsView{
		ClusterID:   rt.cfg.ClusterID,
		Deployments: deployments,
		Pods:        pods,
	}, http.StatusOK, nil
}

func extractPodSpecSummary(podSpec map[string]any) (containers []string, primaryImage, cpuReq, memLim string, hasSidecar bool) {
	if podSpec == nil {
		return nil, "", "", "", false
	}
	rawCtrs, ok := podSpec["containers"].([]any)
	if !ok {
		return nil, "", "", "", false
	}
	for idx, rc := range rawCtrs {
		cm, ok := rc.(map[string]any)
		if !ok {
			continue
		}
		cName := mapStr(cm, "name")
		if cName != "" {
			containers = append(containers, cName)
			if cName == sidecar.SidecarContainerName {
				hasSidecar = true
			}
		}
		if idx == 0 {
			primaryImage = mapStr(cm, "image")
			if res, ok := cm["resources"].(map[string]any); ok {
				if reqs, ok := res["requests"].(map[string]any); ok {
					cpuReq = mapStr(reqs, "cpu")
				}
				if lims, ok := res["limits"].(map[string]any); ok {
					memLim = mapStr(lims, "memory")
				}
			}
		}
	}
	return containers, primaryImage, cpuReq, memLim, hasSidecar
}

func (rt *Runtime) k8sListServices(ctx context.Context, now time.Time) ([]explorer.ServiceInfo, int, error) {
	body, code, err := rt.getKubeWithStatus(ctx, "/api/v1/services", 8<<20)
	if err != nil {
		return nil, code, err
	}
	var rawList struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(body, &rawList); err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("parse k8s services: %w", err)
	}

	out := make([]explorer.ServiceInfo, 0, len(rawList.Items))
	for _, rawItem := range rawList.Items {
		var doc map[string]any
		if err := json.Unmarshal(rawItem, &doc); err != nil || doc == nil {
			continue
		}
		if _, ok := doc["apiVersion"]; !ok {
			doc["apiVersion"] = "v1"
		}
		if _, ok := doc["kind"]; !ok {
			doc["kind"] = "Service"
		}
		explorer.SanitizeWorkloadManifestDoc(doc)
		manifestYAML := explorer.MarshalYAMLString(doc)

		meta, _ := doc["metadata"].(map[string]any)
		spec, _ := doc["spec"].(map[string]any)
		statusMap, _ := doc["status"].(map[string]any)

		var ports []string
		if rawPorts, ok := spec["ports"].([]any); ok {
			for _, rp := range rawPorts {
				pm, ok := rp.(map[string]any)
				if !ok {
					continue
				}
				portNum := mapInt(pm, "port")
				nodePort := mapInt(pm, "nodePort")
				proto := mapStr(pm, "protocol")
				if proto == "" {
					proto = "TCP"
				}
				if nodePort > 0 {
					ports = append(ports, fmt.Sprintf("%d:%d/%s", portNum, nodePort, proto))
				} else {
					ports = append(ports, fmt.Sprintf("%d/%s", portNum, proto))
				}
			}
		}

		selector := make(map[string]string)
		if rawSel, ok := spec["selector"].(map[string]any); ok {
			for k, v := range rawSel {
				selector[k] = fmt.Sprint(v)
			}
		}

		extIP := ""
		if lb, ok := statusMap["loadBalancer"].(map[string]any); ok {
			if ing, ok := lb["ingress"].([]any); ok && len(ing) > 0 {
				if im, ok := ing[0].(map[string]any); ok {
					extIP = mapStr(im, "ip")
					if extIP == "" {
						extIP = mapStr(im, "hostname")
					}
				}
			}
		}
		if extIP == "" {
			if eips, ok := spec["externalIPs"].([]any); ok && len(eips) > 0 {
				extIP = fmt.Sprint(eips[0])
			}
		}

		svcType := mapStr(spec, "type")
		if svcType == "" {
			svcType = "ClusterIP"
		}

		out = append(out, explorer.ServiceInfo{
			Name:         mapStr(meta, "name"),
			Namespace:    mapStr(meta, "namespace"),
			Type:         svcType,
			ClusterIP:    mapStr(spec, "clusterIP"),
			ExternalIP:   extIP,
			Ports:        ports,
			Selector:     selector,
			Age:          explorer.FormatAge(now, parseK8sTime(mapStr(meta, "creationTimestamp"))),
			ManifestYAML: manifestYAML,
		})
	}
	return out, http.StatusOK, nil
}

func (rt *Runtime) k8sListEvents(ctx context.Context, now time.Time) ([]explorer.ClusterEvent, int, error) {
	body, code, err := rt.getKubeWithStatus(ctx, "/api/v1/events?limit=200", 8<<20)
	if err != nil {
		return nil, code, err
	}
	var list struct {
		Items []struct {
			Metadata struct {
				UID               string `json:"uid"`
				Name              string `json:"name"`
				Namespace         string `json:"namespace"`
				CreationTimestamp string `json:"creationTimestamp"`
			} `json:"metadata"`
			Type           string `json:"type"`
			Reason         string `json:"reason"`
			Message        string `json:"message"`
			Count          int    `json:"count"`
			LastTimestamp  string `json:"lastTimestamp"`
			EventTime      string `json:"eventTime"`
			InvolvedObject struct {
				Kind      string `json:"kind"`
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"involvedObject"`
			Source struct {
				Component string `json:"component"`
			} `json:"source"`
			ReportingComponent string `json:"reportingComponent"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("parse k8s events: %w", err)
	}

	out := make([]explorer.ClusterEvent, 0, len(list.Items))
	for _, item := range list.Items {
		ts := parseK8sTime(item.LastTimestamp)
		if ts.IsZero() {
			ts = parseK8sTime(item.EventTime)
		}
		if ts.IsZero() {
			ts = parseK8sTime(item.Metadata.CreationTimestamp)
		}
		if ts.IsZero() {
			ts = now
		}
		id := item.Metadata.UID
		if id == "" {
			id = item.Metadata.Name
		}
		ns := item.InvolvedObject.Namespace
		if ns == "" {
			ns = item.Metadata.Namespace
		}
		src := item.Source.Component
		if src == "" {
			src = item.ReportingComponent
		}
		if src == "" {
			src = "kubernetes"
		}
		cnt := item.Count
		if cnt <= 0 {
			cnt = 1
		}
		evType := item.Type
		if evType == "" {
			evType = "Normal"
		}
		out = append(out, explorer.ClusterEvent{
			ID:        id,
			Type:      evType,
			Reason:    item.Reason,
			Namespace: ns,
			Object:    fmt.Sprintf("%s/%s", item.InvolvedObject.Kind, item.InvolvedObject.Name),
			Source:    src,
			Message:   item.Message,
			Count:     cnt,
			LastSeen:  ts,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	return out, http.StatusOK, nil
}

type k8sCRDItem struct {
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Spec struct {
		Group string `json:"group"`
		Scope string `json:"scope"`
		Names struct {
			Plural     string   `json:"plural"`
			Kind       string   `json:"kind"`
			ShortNames []string `json:"shortNames"`
		} `json:"names"`
		Versions []struct {
			Name    string `json:"name"`
			Served  bool   `json:"served"`
			Storage bool   `json:"storage"`
		} `json:"versions"`
	} `json:"spec"`
}

func (c k8sCRDItem) resolvedVersion() string {
	for _, v := range c.Spec.Versions {
		if v.Storage && v.Name != "" {
			return v.Name
		}
	}
	for _, v := range c.Spec.Versions {
		if v.Served && v.Name != "" {
			return v.Name
		}
	}
	if len(c.Spec.Versions) > 0 {
		return c.Spec.Versions[0].Name
	}
	return "v1"
}

func (rt *Runtime) k8sListCRDs(ctx context.Context) ([]explorer.CRDInfo, int, error) {
	body, code, err := rt.getKubeWithStatus(ctx, "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", 8<<20)
	if err != nil {
		return nil, code, err
	}
	var list struct {
		Items []k8sCRDItem `json:"items"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("parse k8s CRDs: %w", err)
	}
	out := make([]explorer.CRDInfo, 0, len(list.Items))
	for _, item := range list.Items {
		if strings.TrimSpace(item.Spec.Group) == "" {
			continue
		}
		out = append(out, explorer.CRDInfo{
			Name:       item.Metadata.Name,
			Group:      item.Spec.Group,
			Version:    item.resolvedVersion(),
			Kind:       item.Spec.Names.Kind,
			Scope:      item.Spec.Scope,
			ShortNames: item.Spec.Names.ShortNames,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, http.StatusOK, nil
}

func (rt *Runtime) k8sListCRDInstances(ctx context.Context, now time.Time, rawCRDName string) (*explorer.CRDInstancesResponse, int, error) {
	crdName := strings.TrimSpace(rawCRDName)
	if err := domain.ValidateDNS1123Subdomain(crdName); err != nil {
		return nil, http.StatusBadRequest, fmt.Errorf("invalid crd_name: %w", err)
	}

	// Look up CRD definition via /apis/apiextensions.k8s.io/v1/customresourcedefinitions so the
	// agent never constructs arbitrary KubeAPI paths or accesses core v1 resources such as secrets.
	body, code, err := rt.getKubeWithStatus(ctx, "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", 8<<20)
	if err != nil {
		return nil, code, err
	}
	var crdList struct {
		Items []k8sCRDItem `json:"items"`
	}
	if err := json.Unmarshal(body, &crdList); err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("parse k8s CRDs: %w", err)
	}

	var matched *k8sCRDItem
	for i := range crdList.Items {
		if crdList.Items[i].Metadata.Name == crdName {
			matched = &crdList.Items[i]
			break
		}
	}
	if matched == nil {
		return nil, http.StatusNotFound, fmt.Errorf("custom resource definition not found: %s", crdName)
	}

	group := strings.TrimSpace(matched.Spec.Group)
	version := strings.TrimSpace(matched.resolvedVersion())
	plural := strings.TrimSpace(matched.Spec.Names.Plural)
	kind := strings.TrimSpace(matched.Spec.Names.Kind)

	// Explicitly block empty group (core v1) and any secret-named resource.
	if group == "" || strings.EqualFold(plural, "secrets") || strings.EqualFold(kind, "Secret") {
		return nil, http.StatusForbidden, errors.New("access to core v1 or secret resources is forbidden")
	}
	if err := domain.ValidateDNS1123Subdomain(group); err != nil {
		return nil, http.StatusBadRequest, fmt.Errorf("invalid CRD group: %w", err)
	}
	if err := domain.ValidateDNS1123Label(version); err != nil {
		return nil, http.StatusBadRequest, fmt.Errorf("invalid CRD version: %w", err)
	}
	if err := domain.ValidateDNS1123Label(plural); err != nil {
		return nil, http.StatusBadRequest, fmt.Errorf("invalid CRD plural: %w", err)
	}

	instPath := fmt.Sprintf("/apis/%s/%s/%s?limit=200", url.PathEscape(group), url.PathEscape(version), url.PathEscape(plural))
	instBody, instCode, instErr := rt.getKubeWithStatus(ctx, instPath, 8<<20)
	if instErr != nil {
		return nil, instCode, instErr
	}

	var rawList struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(instBody, &rawList); err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("parse CRD instances: %w", err)
	}

	instances := make([]explorer.CRDInstance, 0, len(rawList.Items))
	for _, rawItem := range rawList.Items {
		var doc map[string]any
		if err := json.Unmarshal(rawItem, &doc); err != nil || doc == nil {
			continue
		}
		explorer.SanitizeWorkloadManifestDoc(doc)
		sanitizeCRDManifestDoc(doc)
		meta, _ := doc["metadata"].(map[string]any)
		statusMap, _ := doc["status"].(map[string]any)
		created := parseK8sTime(mapStr(meta, "creationTimestamp"))

		st := mapStr(statusMap, "phase")
		if st == "" {
			st = mapStr(statusMap, "state")
		}
		if st == "" {
			st = "Active"
		}
		apiVer := mapStr(doc, "apiVersion")
		if apiVer == "" {
			apiVer = group + "/" + version
		}
		itemKind := mapStr(doc, "kind")
		if itemKind == "" {
			itemKind = kind
		}
		instances = append(instances, explorer.CRDInstance{
			Name:         mapStr(meta, "name"),
			Namespace:    mapStr(meta, "namespace"),
			APIVersion:   apiVer,
			Kind:         itemKind,
			Status:       st,
			Summary:      fmt.Sprintf("%s %s", itemKind, mapStr(meta, "name")),
			Age:          explorer.FormatAge(now, created),
			CreatedAt:    created,
			ManifestYAML: explorer.MarshalYAMLString(doc),
		})
	}

	crdInfo := explorer.CRDInfo{
		Name:          matched.Metadata.Name,
		Group:         group,
		Version:       version,
		Kind:          kind,
		Scope:         matched.Spec.Scope,
		ShortNames:    matched.Spec.Names.ShortNames,
		InstanceCount: len(instances),
	}
	return &explorer.CRDInstancesResponse{
		ClusterID: rt.cfg.ClusterID,
		CRD:       crdInfo,
		CRDName:   crdInfo.Name,
		Group:     group,
		Version:   version,
		Kind:      kind,
		Scope:     crdInfo.Scope,
		Instances: instances,
	}, http.StatusOK, nil
}

func (rt *Runtime) k8sPodLogs(ctx context.Context, params map[string]string) (*explorer.PodLogsResponse, int, error) {
	ns := strings.TrimSpace(params["namespace"])
	pod := strings.TrimSpace(params["pod"])
	container := strings.TrimSpace(params["container"])
	if err := explorer.ValidatePodTarget(ns, pod, container); err != nil {
		return nil, http.StatusBadRequest, err
	}

	tail := explorer.DefaultLogTail
	tailWasSet := false
	if rawTail := strings.TrimSpace(params["tail"]); rawTail != "" {
		parsed, err := strconv.Atoi(rawTail)
		if err != nil {
			return nil, http.StatusBadRequest, errors.New("tail must be an integer")
		}
		tail = parsed
		tailWasSet = true
	}
	clampedTail := explorer.ClampTail(tail, tailWasSet)

	includeTS := true
	if rawTS := strings.TrimSpace(params["timestamps"]); rawTS != "" {
		lower := strings.ToLower(rawTS)
		includeTS = lower == "true" || lower == "1" || lower == "yes"
	}

	// Best-effort fetch pod metadata to populate container list & sidecar flag.
	var containers []string
	hasSidecar := false
	podMetaPath := fmt.Sprintf("/api/v1/namespaces/%s/pods/%s", url.PathEscape(ns), url.PathEscape(pod))
	if podBody, _, perr := rt.getKubeWithStatus(ctx, podMetaPath, 1<<20); perr == nil {
		var podDoc map[string]any
		if json.Unmarshal(podBody, &podDoc) == nil {
			if spec, ok := podDoc["spec"].(map[string]any); ok {
				containers, _, _, _, hasSidecar = extractPodSpecSummary(spec)
			}
		}
	}
	if container == "" && len(containers) > 0 {
		container = containers[0]
	}

	q := url.Values{}
	q.Set("timestamps", "true")
	q.Set("tailLines", strconv.Itoa(clampedTail))
	if container != "" {
		q.Set("container", container)
	}
	if rawSince := strings.TrimSpace(params["since_seconds"]); rawSince != "" {
		if sec, err := strconv.Atoi(rawSince); err == nil && sec > 0 {
			q.Set("sinceSeconds", strconv.Itoa(sec))
		}
	}

	logPath := fmt.Sprintf("/api/v1/namespaces/%s/pods/%s/log?%s", url.PathEscape(ns), url.PathEscape(pod), q.Encode())
	rawLogs, code, err := rt.getKubeWithStatus(ctx, logPath, maxPodLogsReadBytes)
	if err != nil {
		return nil, code, err
	}

	searchLower := strings.ToLower(strings.TrimSpace(params["search"]))
	lines := make([]explorer.PodLogLine, 0)
	sc := bufio.NewScanner(bytes.NewReader(rawLogs))
	sc.Buffer(make([]byte, 32<<10), maxPodLogsReadBytes)
	for sc.Scan() {
		rawLine := sc.Text()
		if rawLine == "" {
			continue
		}
		tsStr := ""
		msg := rawLine
		if spaceIdx := strings.IndexByte(rawLine, ' '); spaceIdx > 0 {
			cand := rawLine[:spaceIdx]
			if _, perr := time.Parse(time.RFC3339Nano, cand); perr == nil {
				if includeTS {
					tsStr = cand
				}
				msg = rawLine[spaceIdx+1:]
			}
		}
		level, stream := classifyLogLine(msg)
		if searchLower != "" {
			haystack := strings.ToLower(level + " " + stream + " " + msg)
			if !strings.Contains(haystack, searchLower) {
				continue
			}
		}
		lines = append(lines, explorer.PodLogLine{
			Timestamp: tsStr,
			Stream:    stream,
			Level:     level,
			Message:   msg,
		})
	}
	if len(lines) > clampedTail {
		lines = lines[len(lines)-clampedTail:]
	}

	return &explorer.PodLogsResponse{
		ClusterID:  rt.cfg.ClusterID,
		Namespace:  ns,
		Pod:        pod,
		Container:  container,
		Containers: containers,
		HasSidecar: hasSidecar,
		Lines:      lines,
	}, http.StatusOK, nil
}

func classifyLogLine(msg string) (level, stream string) {
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "error") || strings.Contains(lower, "fatal") || strings.Contains(lower, "panic") || strings.Contains(lower, "oomkilled"):
		return "ERROR", "stderr"
	case strings.Contains(lower, "warn"):
		return "WARN", "stderr"
	default:
		return "INFO", "stdout"
	}
}

// --- Defense-in-Depth Pod Exec over K8s WebSocket v5.channel.k8s.io ---

func (rt *Runtime) handleTunnelPodExec(ctx context.Context, req tunnel.Request, now time.Time) tunnel.Response {
	ns := strings.TrimSpace(req.Params["namespace"])
	pod := strings.TrimSpace(req.Params["pod"])
	container := strings.TrimSpace(req.Params["container"])
	command := req.Params["command"]

	if err := explorer.ValidateExecInput(ns, pod, container, command); err != nil {
		return tunnel.Response{
			RequestID:   req.RequestID,
			ClusterID:   rt.cfg.ClusterID,
			StatusCode:  http.StatusBadRequest,
			Error:       err.Error(),
			CompletedAt: time.Now().UTC(),
		}
	}

	// MANDATORY AGENT-SIDE DEFENSE-IN-DEPTH: Re-evaluate command against shared Runtime-Allowlist
	// BEFORE contacting Kubernetes API. Even a forged/compromised Hub frame cannot execute disallowed commands.
	tokens, denyReason, allowed := explorer.EvaluatePodExecCommand(command, 0)
	if !allowed {
		trimmedCmd := strings.TrimSpace(command)
		if (strings.HasPrefix(trimmedCmd, "curl ") || strings.HasPrefix(trimmedCmd, "wget ")) &&
			(strings.Contains(trimmedCmd, "127.0.0.1:") || strings.Contains(trimmedCmd, "localhost:")) &&
			strings.Contains(trimmedCmd, "/metrics") {
			// Derive sidecar port locally from the pod's actual observer sidecar container spec in Kubernetes
			// rather than trusting Hub-supplied req.Params["sidecar_port"].
			if sidecarPort := rt.lookupPodSidecarPort(ctx, ns, pod); sidecarPort > 0 {
				tokens, denyReason, allowed = explorer.EvaluatePodExecCommand(command, sidecarPort)
			}
		}
	}
	if !allowed {
		denied := explorer.PodExecResponse{
			ClusterID:       rt.cfg.ClusterID,
			Namespace:       ns,
			Pod:             pod,
			Container:       container,
			Command:         strings.TrimSpace(command),
			Allowed:         false,
			GuardrailEffect: domain.PolicyEffectDeny,
			ExitCode:        126,
			Stderr:          "opencube-guardrails [DENY]: " + denyReason,
			Reason:          denyReason,
			ExecutedAt:      now,
		}
		raw, _ := json.Marshal(denied)
		return tunnel.Response{
			RequestID:   req.RequestID,
			ClusterID:   rt.cfg.ClusterID,
			StatusCode:  http.StatusOK,
			Payload:     raw,
			CompletedAt: time.Now().UTC(),
		}
	}

	if strings.TrimSpace(rt.cfg.KubeAPIURL) == "" {
		return tunnel.Response{
			RequestID:   req.RequestID,
			ClusterID:   rt.cfg.ClusterID,
			StatusCode:  http.StatusServiceUnavailable,
			Error:       "agent kube-api-url is not configured",
			CompletedAt: time.Now().UTC(),
		}
	}

	stdout, stderr, exitCode, code, err := rt.k8sExecPod(ctx, ns, pod, container, tokens)
	if err != nil {
		return tunnel.Response{
			RequestID:   req.RequestID,
			ClusterID:   rt.cfg.ClusterID,
			StatusCode:  code,
			Error:       err.Error(),
			CompletedAt: time.Now().UTC(),
		}
	}

	// Defense-in-depth scrubbing: if env/printenv runs inside a live pod, scrub any sensitive KEY=VALUE output.
	if len(tokens) > 0 && (tokens[0] == "env" || tokens[0] == "printenv") {
		stdout = scrubSensitiveEnvOutput(stdout)
	}

	res := explorer.PodExecResponse{
		ClusterID:       rt.cfg.ClusterID,
		Namespace:       ns,
		Pod:             pod,
		Container:       container,
		Command:         strings.TrimSpace(command),
		Allowed:         true,
		GuardrailEffect: domain.PolicyEffectRuntimeAllowlist,
		ExitCode:        exitCode,
		Stdout:          stdout,
		Stderr:          stderr,
		Reason:          "executed via live agent tunnel under OpenCube Runtime-Allowlist Guardrail",
		ExecutedAt:      now,
	}
	raw, _ := json.Marshal(res)
	return tunnel.Response{
		RequestID:   req.RequestID,
		ClusterID:   rt.cfg.ClusterID,
		StatusCode:  http.StatusOK,
		Payload:     raw,
		CompletedAt: time.Now().UTC(),
	}
}

func (rt *Runtime) lookupPodSidecarPort(ctx context.Context, ns, pod string) int {
	if strings.TrimSpace(rt.cfg.KubeAPIURL) == "" {
		return 0
	}
	podMetaPath := fmt.Sprintf("/api/v1/namespaces/%s/pods/%s", url.PathEscape(ns), url.PathEscape(pod))
	podBody, _, err := rt.getKubeWithStatus(ctx, podMetaPath, 1<<20)
	if err != nil {
		return 0
	}
	var podDoc struct {
		Spec struct {
			Containers []struct {
				Name  string `json:"name"`
				Ports []struct {
					ContainerPort int `json:"containerPort"`
				} `json:"ports"`
			} `json:"containers"`
		} `json:"spec"`
	}
	if json.Unmarshal(podBody, &podDoc) != nil {
		return 0
	}
	for _, c := range podDoc.Spec.Containers {
		if c.Name == sidecar.SidecarContainerName {
			for _, p := range c.Ports {
				if p.ContainerPort > 0 && p.ContainerPort <= 65535 {
					return p.ContainerPort
				}
			}
		}
	}
	return 0
}

var (
	posixEnvLineRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	crdSecretValueRe = regexp.MustCompile(`(?i)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|authorization\s*[:=]\s*(?:bearer|basic|token)\s+\S+|\bbearer\s+[A-Za-z0-9._~+/=-]{8,}|[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@|\b(?:(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b)`)
)

func isSensitiveCRDFieldName(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	if lk == "data" || lk == "stringdata" || lk == "signature" || lk == "clientsecret" || lk == "client_secret" {
		return true
	}
	return explorer.IsSensitiveEnv(k, "")
}

func sanitizeCRDManifestDoc(node any) {
	switch t := node.(type) {
	case map[string]any:
		for k, v := range t {
			if isSensitiveCRDFieldName(k) {
				switch v.(type) {
				case string:
					t[k] = "[REDACTED]"
				case map[string]any:
					t[k] = map[string]any{"redacted": "[REDACTED]"}
				case []any:
					t[k] = []any{"[REDACTED]"}
				default:
					if v != nil {
						t[k] = "[REDACTED]"
					}
				}
				continue
			}
			if strVal, ok := v.(string); ok {
				if crdSecretValueRe.MatchString(strVal) || explorer.IsSensitiveEnv("", strVal) {
					t[k] = "[REDACTED]"
					continue
				}
				// Scrub embedded KEY=VALUE or YAML secret lines inside multi-line strings (e.g. Helm values).
				if strings.Contains(strVal, "\n") {
					t[k] = scrubSensitiveEnvOutput(strVal)
				}
				continue
			}
			sanitizeCRDManifestDoc(v)
		}
	case []any:
		for i, item := range t {
			if strVal, ok := item.(string); ok {
				if crdSecretValueRe.MatchString(strVal) || explorer.IsSensitiveEnv("", strVal) {
					t[i] = "[REDACTED]"
				}
				continue
			}
			sanitizeCRDManifestDoc(item)
		}
	}
}

func scrubSensitiveEnvOutput(raw string) string {
	if raw == "" {
		return raw
	}
	lines := strings.Split(raw, "\n")
	redactingMultiline := false
	inPEM := false
	for i, line := range lines {
		upper := strings.ToUpper(line)
		if strings.Contains(upper, "-----BEGIN ") && strings.Contains(upper, "PRIVATE KEY-----") {
			inPEM = true
			lines[i] = "[REDACTED]"
			continue
		}
		if inPEM {
			lines[i] = "[REDACTED]"
			if strings.Contains(upper, "-----END ") && strings.Contains(upper, "PRIVATE KEY-----") {
				inPEM = false
			}
			continue
		}
		if posixEnvLineRe.MatchString(line) {
			redactingMultiline = false
			eqIdx := strings.IndexByte(line, '=')
			k := line[:eqIdx]
			v := line[eqIdx+1:]
			if explorer.IsSensitiveEnv(k, v) || crdSecretValueRe.MatchString(v) {
				lines[i] = k + "=[REDACTED]"
				redactingMultiline = true
			}
			continue
		}
		if redactingMultiline {
			lines[i] = "[REDACTED]"
			continue
		}
		if explorer.IsSensitiveEnv("", line) || crdSecretValueRe.MatchString(line) {
			lines[i] = "[REDACTED]"
		}
	}
	return strings.Join(lines, "\n")
}

// k8sExecPod executes an allowlisted command via Kubernetes v5/v4 WebSocket exec protocol
// (zero external dependencies) with clean fallback for JSON HTTP test servers.
func (rt *Runtime) k8sExecPod(ctx context.Context, ns, pod, container string, tokens []string) (stdout, stderr string, exitCode int, httpCode int, err error) {
	baseURL, err := url.Parse(strings.TrimRight(rt.cfg.KubeAPIURL, "/"))
	if err != nil {
		return "", "", 1, http.StatusInternalServerError, fmt.Errorf("invalid kube api url: %w", err)
	}

	q := url.Values{}
	q.Set("stdout", "true")
	q.Set("stderr", "true")
	q.Set("tty", "false")
	if container != "" {
		q.Set("container", container)
	}
	for _, tok := range tokens {
		q.Add("command", tok)
	}
	reqPath := fmt.Sprintf("%s/api/v1/namespaces/%s/pods/%s/exec?%s",
		strings.TrimRight(baseURL.Path, "/"),
		url.PathEscape(ns),
		url.PathEscape(pod),
		q.Encode(),
	)

	hostPort := baseURL.Host
	if _, _, splitErr := net.SplitHostPort(hostPort); splitErr != nil {
		if strings.EqualFold(baseURL.Scheme, "https") {
			hostPort = net.JoinHostPort(hostPort, "443")
		} else {
			hostPort = net.JoinHostPort(hostPort, "80")
		}
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	var conn net.Conn
	if strings.EqualFold(baseURL.Scheme, "https") {
		var tlsCfg *tls.Config
		if rt.kubeClient != nil {
			if tr, ok := rt.kubeClient.Transport.(*http.Transport); ok && tr.TLSClientConfig != nil {
				tlsCfg = tr.TLSClientConfig.Clone()
			}
		}
		if tlsCfg == nil {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: rt.cfg.InsecureSkipTLSVerify}
		}
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = baseURL.Hostname()
		}
		rawConn, derr := dialer.DialContext(ctx, "tcp", hostPort)
		if derr != nil {
			return "", "", 1, http.StatusBadGateway, fmt.Errorf("dial kube api exec: %w", derr)
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		if herr := tlsConn.HandshakeContext(ctx); herr != nil {
			_ = rawConn.Close()
			return "", "", 1, http.StatusBadGateway, fmt.Errorf("tls handshake kube api exec: %w", herr)
		}
		conn = tlsConn
	} else {
		rawConn, derr := dialer.DialContext(ctx, "tcp", hostPort)
		if derr != nil {
			return "", "", 1, http.StatusBadGateway, fmt.Errorf("dial kube api exec: %w", derr)
		}
		conn = rawConn
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}

	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	wsKey := base64.StdEncoding.EncodeToString(nonce)

	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", reqPath)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", baseURL.Host)
	fmt.Fprintf(&reqBuf, "Upgrade: websocket\r\n")
	fmt.Fprintf(&reqBuf, "Connection: Upgrade\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", wsKey)
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Version: 13\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Protocol: v5.channel.k8s.io, v4.channel.k8s.io\r\n")
	if tok := rt.kubeBearerToken(); tok != "" {
		fmt.Fprintf(&reqBuf, "Authorization: Bearer %s\r\n", tok)
	}
	fmt.Fprintf(&reqBuf, "\r\n")

	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		return "", "", 1, http.StatusBadGateway, fmt.Errorf("write kube exec upgrade: %w", err)
	}

	br := bufio.NewReader(conn)
	httpResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		return "", "", 1, http.StatusBadGateway, fmt.Errorf("read kube exec response: %w", err)
	}

	// Lightweight HTTP 200 JSON fallback (for mock/test K8s servers without WS hijack).
	if httpResp.StatusCode == http.StatusOK {
		defer httpResp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(httpResp.Body, maxPodExecOutputBytes))
		var jsonOut struct {
			Stdout   string `json:"stdout"`
			Stderr   string `json:"stderr"`
			ExitCode int    `json:"exit_code"`
		}
		if json.Unmarshal(body, &jsonOut) == nil && (jsonOut.Stdout != "" || jsonOut.Stderr != "" || jsonOut.ExitCode != 0) {
			return jsonOut.Stdout, jsonOut.Stderr, jsonOut.ExitCode, http.StatusOK, nil
		}
		return string(body), "", 0, http.StatusOK, nil
	}

	if httpResp.StatusCode != http.StatusSwitchingProtocols {
		defer httpResp.Body.Close()
		msg, _ := io.ReadAll(io.LimitReader(httpResp.Body, 512))
		return "", "", 1, httpResp.StatusCode, fmt.Errorf("kube exec failed (HTTP %d): %s", httpResp.StatusCode, strings.TrimSpace(string(msg)))
	}

	// Verify RFC 6455 Sec-WebSocket-Accept header unconditionally.
	h := sha1.New()
	_, _ = h.Write([]byte(wsKey + wsRFC6455GUID))
	expectedAccept := base64.StdEncoding.EncodeToString(h.Sum(nil))
	if got := strings.TrimSpace(httpResp.Header.Get("Sec-WebSocket-Accept")); got != expectedAccept {
		return "", "", 1, http.StatusBadGateway, errors.New("missing or invalid Sec-WebSocket-Accept from kube api")
	}

	var outBuf, errBuf, statusBuf bytes.Buffer
	var activeChannel byte
	routeData := func(ch byte, data []byte) {
		switch ch {
		case 1:
			appendCapped(&outBuf, data, maxPodExecOutputBytes)
		case 2:
			appendCapped(&errBuf, data, maxPodExecOutputBytes)
		case 3:
			appendCapped(&statusBuf, data, 64<<10)
		}
	}
	for {
		fin, opcode, payload, ferr := readWSFrame(br, maxPodExecOutputBytes)
		if ferr != nil {
			if errors.Is(ferr, io.EOF) {
				break
			}
			// If we already collected output and peer closed cleanly, accept it.
			if outBuf.Len() > 0 || errBuf.Len() > 0 || statusBuf.Len() > 0 {
				break
			}
			return "", "", 1, http.StatusBadGateway, fmt.Errorf("read kube exec ws frame: %w", ferr)
		}
		switch opcode {
		case 0x8: // Close
			goto done
		case 0x9: // Ping -> send masked Pong
			_ = writeWSMaskedFrame(conn, 0xA, payload)
		case 0x1, 0x2: // Text / Binary initial frame (first byte is K8s channel ID)
			if len(payload) < 1 {
				if fin {
					activeChannel = 0
				}
				continue
			}
			activeChannel = payload[0]
			routeData(activeChannel, payload[1:])
			if fin {
				activeChannel = 0
			}
		case 0x0: // RFC 6455 Continuation frame (raw bytes for activeChannel, NO channel prefix)
			if activeChannel != 0 && len(payload) > 0 {
				routeData(activeChannel, payload)
			}
			if fin {
				activeChannel = 0
			}
		}
	}

done:
	exitCode = parseK8sExecExitCode(statusBuf.Bytes())
	return outBuf.String(), errBuf.String(), exitCode, http.StatusOK, nil
}

func appendCapped(buf *bytes.Buffer, data []byte, maxBytes int) {
	rem := maxBytes - buf.Len()
	if rem <= 0 {
		return
	}
	if len(data) > rem {
		data = data[:rem]
	}
	_, _ = buf.Write(data)
}

func parseK8sExecExitCode(raw []byte) int {
	if len(raw) == 0 {
		return 0
	}
	var st struct {
		Status  string `json:"status"`
		Reason  string `json:"reason"`
		Details struct {
			Causes []struct {
				Reason  string `json:"reason"`
				Message string `json:"message"`
			} `json:"causes"`
		} `json:"details"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return 0
	}
	if strings.EqualFold(st.Status, "Success") {
		return 0
	}
	for _, c := range st.Details.Causes {
		if strings.EqualFold(c.Reason, "ExitCode") {
			if code, err := strconv.Atoi(strings.TrimSpace(c.Message)); err == nil {
				return code
			}
		}
	}
	if strings.EqualFold(st.Status, "Failure") {
		return 1
	}
	return 0
}

func readWSFrame(r io.Reader, maxPayload int) (bool, byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	fin := (hdr[0] & 0x80) != 0
	opcode := hdr[0] & 0x0f
	masked := (hdr[1] & 0x80) != 0
	length := uint64(hdr[1] & 0x7f)

	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	if length > uint64(maxPayload) {
		return false, 0, nil, fmt.Errorf("websocket frame payload %d exceeds cap %d", length, maxPayload)
	}

	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(r, maskKey[:]); err != nil {
			return false, 0, nil, err
		}
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return false, 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}
	return fin, opcode, payload, nil
}

func writeWSMaskedFrame(w io.Writer, opcode byte, payload []byte) error {
	var maskKey [4]byte
	_, _ = rand.Read(maskKey[:])

	var buf bytes.Buffer
	buf.WriteByte(0x80 | (opcode & 0x0f))
	n := len(payload)
	switch {
	case n <= 125:
		buf.WriteByte(0x80 | byte(n))
	case n <= 65535:
		buf.WriteByte(0x80 | 126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		buf.Write(ext[:])
	default:
		buf.WriteByte(0x80 | 127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		buf.Write(ext[:])
	}
	buf.Write(maskKey[:])
	for i, b := range payload {
		buf.WriteByte(b ^ maskKey[i%4])
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// --- JSON Map Helpers ---

func mapStr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if ok {
		return s
	}
	return fmt.Sprint(v)
}

func mapInt(m map[string]any, key string) int {
	if m == nil {
		return 0
	}
	v, ok := m[key]
	if !ok || v == nil {
		return 0
	}
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	default:
		return 0
	}
}
