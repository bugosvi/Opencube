package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/explorer"
	"github.com/bugosvi/Opencube/internal/gitbridge"
	"github.com/bugosvi/Opencube/internal/llm"
	"github.com/bugosvi/Opencube/internal/tunnel"
	"gopkg.in/yaml.v3"
)

const maxRCAToolResultBytes = 4096

var (
	authSchemeTokenRe = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*(?:bearer|basic|token)\s+)([^\s"',;}\]]+)`)
	bearerTokenRe     = regexp.MustCompile(`(?i)(\bbearer\s+)([A-Za-z0-9._~+/=-]{8,})`)
	credURIRe         = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)`)
	secretPrefixRe    = regexp.MustCompile(`\b(?:(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b`)
	sensitiveLineRe   = regexp.MustCompile(`(?i)((?:password|passwd|secret|token|api[_-]?key|private[_-]?key|credential|database_url|aws_secret_access_key)\s*[:=]\s*)([^\s"',;}\]]+)`)
)

type hubRCAToolExecutor struct {
	srv *Server
	cls *domain.Cluster
	inc *domain.Incident
}

func (s *Server) newRCAToolExecutor(cls *domain.Cluster, inc *domain.Incident) llm.ToolExecutor {
	if cls == nil {
		return nil
	}
	return &hubRCAToolExecutor{
		srv: s,
		cls: cls,
		inc: inc,
	}
}

func (e *hubRCAToolExecutor) Execute(ctx context.Context, name string, rawArgs json.RawMessage) (string, error) {
	if !llm.IsAllowedTool(name) {
		return "", fmt.Errorf("tool %q is not an allowed read-only RCA tool", name)
	}
	var out string
	var err error
	switch name {
	case llm.ToolGetPodLogs:
		out, err = e.execGetPodLogs(ctx, rawArgs)
	case llm.ToolGetWorkloadManifest:
		out, err = e.execGetWorkloadManifest(ctx, rawArgs)
	case llm.ToolGetRecentGitCommits:
		out, err = e.execGetRecentGitCommits(ctx, rawArgs)
	case llm.ToolGetClusterEvents:
		out, err = e.execGetClusterEvents(ctx, rawArgs)
	default:
		return "", fmt.Errorf("unsupported tool %q", name)
	}
	if err != nil {
		return "", err
	}
	out = scrubSensitiveText(out)
	if len(out) > maxRCAToolResultBytes {
		out = out[:maxRCAToolResultBytes]
	}
	return out, nil
}

func (e *hubRCAToolExecutor) defaultNamespace() string {
	if e.inc != nil && strings.TrimSpace(e.inc.Namespace) != "" {
		return strings.TrimSpace(e.inc.Namespace)
	}
	return "default"
}

func (e *hubRCAToolExecutor) defaultResource() string {
	if e.inc != nil && strings.TrimSpace(e.inc.ResourceName) != "" {
		return strings.TrimSpace(e.inc.ResourceName)
	}
	return ""
}

func (e *hubRCAToolExecutor) execGetPodLogs(ctx context.Context, rawArgs json.RawMessage) (string, error) {
	var args struct {
		Namespace string `json:"namespace"`
		Pod       string `json:"pod"`
		Container string `json:"container"`
		TailLines int    `json:"tail_lines"`
		Tail      int    `json:"tail"`
	}
	if len(rawArgs) > 0 {
		_ = json.Unmarshal(rawArgs, &args)
	}
	ns := strings.TrimSpace(args.Namespace)
	if ns == "" {
		ns = e.defaultNamespace()
	}
	if err := domain.ValidateDNS1123Label(ns); err != nil {
		return "", fmt.Errorf("invalid namespace: %w", err)
	}
	pod := strings.TrimSpace(args.Pod)
	if pod == "" {
		pod = e.defaultResource()
	}
	if pod == "" {
		return "", fmt.Errorf("pod name is required")
	}
	if err := domain.ValidateDNS1123Subdomain(pod); err != nil {
		return "", fmt.Errorf("invalid pod name: %w", err)
	}
	tail := args.TailLines
	if tail <= 0 {
		tail = args.Tail
	}
	if tail <= 0 {
		tail = 40
	}
	if tail > 100 {
		tail = 100
	}

	if e.srv.tunnel != nil && e.srv.tunnel.IsConnected(e.cls.ID) {
		var liveLogs explorer.PodLogsResponse
		liveOK, _, _ := e.srv.callTunnelJSON(ctx, e.cls.ID, tunnel.OpPodLogs, map[string]string{
			"namespace": ns,
			"pod":       pod,
			"container": strings.TrimSpace(args.Container),
			"tail":      fmt.Sprintf("%d", tail),
		}, &liveLogs)
		if liveOK && len(liveLogs.Lines) > 0 {
			return formatPodLogLines(liveLogs.Lines), nil
		}
		// If the LLM passed a Deployment/workload name instead of a concrete pod name, resolve
		// the live pod via OpListWorkloads before falling back to GitOps projection.
		var liveWorkloads explorer.WorkloadsView
		if wlOK, _, _ := e.srv.callTunnelJSON(ctx, e.cls.ID, tunnel.OpListWorkloads, map[string]string{"namespace": ns}, &liveWorkloads); wlOK {
			for _, p := range liveWorkloads.Pods {
				if p.Namespace == ns && (p.WorkloadName == pod || strings.HasPrefix(p.Name, pod+"-")) && p.Name != pod {
					var resolvedLogs explorer.PodLogsResponse
					if rOK, _, _ := e.srv.callTunnelJSON(ctx, e.cls.ID, tunnel.OpPodLogs, map[string]string{
						"namespace": ns,
						"pod":       p.Name,
						"container": strings.TrimSpace(args.Container),
						"tail":      fmt.Sprintf("%d", tail),
					}, &resolvedLogs); rOK && len(resolvedLogs.Lines) > 0 {
						return formatPodLogLines(resolvedLogs.Lines), nil
					}
					break
				}
			}
		}
	}

	data, err := e.srv.assembleClusterExplorerData(ctx, e.cls, true)
	if err != nil {
		return "", fmt.Errorf("load cluster explorer projection: %w", err)
	}
	// Resolve deployment name -> pod name in projection when the LLM passes the workload name.
	resolvedPod := pod
	wv := explorer.BuildWorkloads(data)
	for _, p := range wv.Pods {
		if p.Namespace == ns && (p.Name == pod || p.WorkloadName == pod || strings.HasPrefix(p.Name, pod+"-")) {
			resolvedPod = p.Name
			break
		}
	}
	res, err := explorer.BuildPodLogs(data, explorer.PodLogOptions{
		Namespace:  ns,
		Pod:        resolvedPod,
		Container:  strings.TrimSpace(args.Container),
		Tail:       tail,
		TailWasSet: true,
	})
	if err != nil {
		return "", err
	}
	return formatPodLogLines(res.Lines), nil
}

func formatPodLogLines(lines []explorer.PodLogLine) string {
	var sb strings.Builder
	for _, l := range lines {
		if l.Timestamp != "" {
			sb.WriteString(l.Timestamp)
			sb.WriteByte(' ')
		}
		if l.Level != "" {
			sb.WriteString("[" + l.Level + "] ")
		}
		sb.WriteString(l.Message)
		sb.WriteByte('\n')
		if sb.Len() >= maxRCAToolResultBytes {
			break
		}
	}
	return sb.String()
}

func (e *hubRCAToolExecutor) execGetWorkloadManifest(ctx context.Context, rawArgs json.RawMessage) (string, error) {
	var args struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
	}
	if len(rawArgs) > 0 {
		_ = json.Unmarshal(rawArgs, &args)
	}
	ns := strings.TrimSpace(args.Namespace)
	if ns == "" {
		ns = e.defaultNamespace()
	}
	if err := domain.ValidateDNS1123Label(ns); err != nil {
		return "", fmt.Errorf("invalid namespace: %w", err)
	}
	name := strings.TrimSpace(args.Name)
	if name == "" {
		name = e.defaultResource()
	}
	if name == "" {
		return "", fmt.Errorf("workload name is required")
	}
	if err := domain.ValidateDNS1123Subdomain(name); err != nil {
		return "", fmt.Errorf("invalid workload name: %w", err)
	}

	// 1. Live tunnel workload manifest if agent is connected.
	if e.srv.tunnel != nil && e.srv.tunnel.IsConnected(e.cls.ID) {
		var wv explorer.WorkloadsView
		liveOK, _, _ := e.srv.callTunnelJSON(ctx, e.cls.ID, tunnel.OpListWorkloads, map[string]string{
			"namespace": ns,
		}, &wv)
		if liveOK {
			for _, w := range wv.Deployments {
				if w.Namespace == ns && strings.EqualFold(w.Name, name) && strings.TrimSpace(w.ManifestYAML) != "" {
					return sanitizeYAMLForRCA(w.ManifestYAML), nil
				}
			}
		}
	}

	// 2. GitOps repository manifest via detected layout (plain, Helm values, or Kustomize).
	if e.srv.cfg.GitBridge != nil && e.cls.GitBinding != nil {
		root := e.cls.GitBinding.ManifestRoot
		if strings.TrimSpace(root) == "" {
			root = "workloads"
		}
		layout := gitbridge.DetectWorkloadLayoutWithReader(root, ns, name, "auto", func(relPath string) (string, bool) {
			return e.srv.cfg.GitBridge.ReadManifest(ctx, e.cls.GitBinding, relPath)
		})
		if strings.TrimSpace(layout.ExistingYAML) != "" {
			return fmt.Sprintf("# layout=%s path=%s\n%s", layout.Type, layout.RelativePath, sanitizeYAMLForRCA(layout.ExistingYAML)), nil
		}
	}

	// 3. Projection fallback.
	data, err := e.srv.assembleClusterExplorerData(ctx, e.cls, true)
	if err != nil {
		return "", fmt.Errorf("load cluster explorer projection: %w", err)
	}
	wv := explorer.BuildWorkloads(data)
	for _, w := range wv.Deployments {
		if w.Namespace == ns && strings.EqualFold(w.Name, name) && strings.TrimSpace(w.ManifestYAML) != "" {
			return sanitizeYAMLForRCA(w.ManifestYAML), nil
		}
	}
	return "", fmt.Errorf("manifest for %s/%s not found", ns, name)
}

func (e *hubRCAToolExecutor) execGetRecentGitCommits(ctx context.Context, rawArgs json.RawMessage) (string, error) {
	var args struct {
		Limit int `json:"limit"`
	}
	if len(rawArgs) > 0 {
		_ = json.Unmarshal(rawArgs, &args)
	}
	limit := args.Limit
	if limit <= 0 {
		limit = 5
	}
	if limit > 20 {
		limit = 20
	}
	if e.srv.cfg.GitBridge == nil || e.cls.GitBinding == nil {
		return "[]", nil
	}
	commits, err := e.srv.cfg.GitBridge.RecentCommits(ctx, e.cls.GitBinding, limit)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(commits)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (e *hubRCAToolExecutor) execGetClusterEvents(ctx context.Context, rawArgs json.RawMessage) (string, error) {
	var args struct {
		Namespace    string `json:"namespace"`
		ResourceName string `json:"resource_name"`
		Limit        int    `json:"limit"`
	}
	if len(rawArgs) > 0 {
		_ = json.Unmarshal(rawArgs, &args)
	}
	nsFilter := strings.TrimSpace(args.Namespace)
	if nsFilter != "" {
		if err := domain.ValidateDNS1123Label(nsFilter); err != nil {
			return "", fmt.Errorf("invalid namespace: %w", err)
		}
	}
	resFilter := strings.TrimSpace(args.ResourceName)
	limit := args.Limit
	if limit <= 0 || limit > 25 {
		limit = 25
	}

	var evts []explorer.ClusterEvent
	if e.srv.tunnel != nil && e.srv.tunnel.IsConnected(e.cls.ID) {
		var liveEvts []explorer.ClusterEvent
		if liveOK, _, _ := e.srv.callTunnelJSON(ctx, e.cls.ID, tunnel.OpListEvents, nil, &liveEvts); liveOK {
			evts = liveEvts
		}
	}
	if len(evts) == 0 {
		data, err := e.srv.assembleClusterExplorerData(ctx, e.cls, false)
		if err != nil {
			return "", err
		}
		evts = explorer.BuildEvents(data)
	}

	filtered := make([]explorer.ClusterEvent, 0, len(evts))
	for _, ev := range evts {
		if nsFilter != "" && ev.Namespace != nsFilter {
			continue
		}
		if resFilter != "" && !strings.Contains(strings.ToLower(ev.Object), strings.ToLower(resFilter)) && !strings.Contains(strings.ToLower(ev.Message), strings.ToLower(resFilter)) {
			continue
		}
		filtered = append(filtered, ev)
		if len(filtered) >= limit {
			break
		}
	}
	raw, err := json.Marshal(filtered)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func sanitizeYAMLForRCA(raw string) string {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil || doc == nil {
		return scrubSensitiveText(raw)
	}
	if kind, _ := doc["kind"].(string); strings.EqualFold(kind, "Secret") {
		return "kind: Secret\nmetadata:\n  name: REDACTED\ndata: REDACTED\n"
	}
	explorer.SanitizeWorkloadManifestDoc(doc)
	redactGenericSecretKeys(doc)
	var sb strings.Builder
	enc := yaml.NewEncoder(&sb)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return scrubSensitiveText(raw)
	}
	_ = enc.Close()
	return scrubSensitiveText(sb.String())
}

func redactGenericSecretKeys(m map[string]any) {
	for k, v := range m {
		kl := strings.ToLower(k)
		if strings.Contains(kl, "secret") || strings.Contains(kl, "password") || strings.Contains(kl, "token") || strings.Contains(kl, "apikey") || strings.Contains(kl, "api_key") || strings.Contains(kl, "privatekey") {
			if _, ok := v.(string); ok {
				m[k] = "[REDACTED]"
				continue
			}
		}
		switch typed := v.(type) {
		case map[string]any:
			redactGenericSecretKeys(typed)
		case []any:
			for _, item := range typed {
				if sub, ok := item.(map[string]any); ok {
					redactGenericSecretKeys(sub)
				}
			}
		}
	}
}

func scrubSensitiveText(s string) string {
	lines := strings.Split(s, "\n")
	inPEM := false
	for i, line := range lines {
		upper := strings.ToUpper(line)
		if strings.Contains(upper, "-----BEGIN ") && strings.Contains(upper, "PRIVATE KEY-----") {
			inPEM = true
			lines[i] = "[REDACTED-PRIVATE-KEY]"
			continue
		}
		if inPEM {
			lines[i] = "[REDACTED-PRIVATE-KEY]"
			if strings.Contains(upper, "-----END ") && strings.Contains(upper, "PRIVATE KEY-----") {
				inPEM = false
			}
			continue
		}
		// Order matters: scrub Authorization: Bearer/Basic/Token <secret> and Bearer <token>
		// BEFORE the generic key=value pattern so the token value itself is redacted.
		line = authSchemeTokenRe.ReplaceAllString(line, "${1}[REDACTED]")
		line = bearerTokenRe.ReplaceAllString(line, "${1}[REDACTED]")
		line = credURIRe.ReplaceAllString(line, "${1}[REDACTED]${3}")
		line = secretPrefixRe.ReplaceAllString(line, "[REDACTED]")
		line = sensitiveLineRe.ReplaceAllString(line, "${1}[REDACTED]")
		lines[i] = line
	}
	return strings.Join(lines, "\n")
}
