package explorer

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/sidecar"
)

const (
	DefaultLogTail = 100
	MinLogTail     = 1
	MaxLogTail     = 1000

	MaxExecCommandLen = 512

	GuardrailExecDenyReason = "Live cluster/pod mutations are blocked by OpenCube Guardrails — submit desired-state changes via GitOps PR"
)

type PodLogOptions struct {
	Namespace   string
	Pod         string
	Container   string
	Tail        int
	TailWasSet  bool
	Search      string
	Timestamps  bool
}

type PodLogLine struct {
	Timestamp string `json:"timestamp,omitempty"`
	Stream    string `json:"stream"`
	Level     string `json:"level"`
	Message   string `json:"message"`
}

type PodLogsResponse struct {
	ClusterID  string       `json:"cluster_id"`
	Namespace  string       `json:"namespace"`
	Pod        string       `json:"pod"`
	Container  string       `json:"container"`
	Containers []string     `json:"containers"`
	HasSidecar bool         `json:"has_sidecar"`
	Lines      []PodLogLine `json:"lines"`
}

type PodExecRequest struct {
	Container string `json:"container,omitempty"`
	Command   string `json:"command"`
}

type PodExecResponse struct {
	ClusterID       string              `json:"cluster_id"`
	Namespace       string              `json:"namespace"`
	Pod             string              `json:"pod"`
	Container       string              `json:"container"`
	Command         string              `json:"command"`
	Allowed         bool                `json:"allowed"`
	GuardrailEffect domain.PolicyEffect `json:"guardrail_effect"`
	ExitCode        int                 `json:"exit_code"`
	Stdout          string              `json:"stdout,omitempty"`
	Stderr          string              `json:"stderr,omitempty"`
	Reason          string              `json:"reason,omitempty"`
	ExecutedAt      time.Time           `json:"executed_at"`
}

// ClampTail clamps a requested log tail line count into [1, 1000], defaulting to 100 when unset.
func ClampTail(raw int, wasSet bool) int {
	if !wasSet {
		return DefaultLogTail
	}
	if raw < MinLogTail {
		return MinLogTail
	}
	if raw > MaxLogTail {
		return MaxLogTail
	}
	return raw
}

// ValidatePodTarget validates DNS-1123 identifiers for namespace, pod, and optional container.
func ValidatePodTarget(namespace, pod, container string) error {
	if err := domain.ValidateDNS1123Label(strings.TrimSpace(namespace)); err != nil {
		return fmt.Errorf("invalid namespace: %w", err)
	}
	if err := domain.ValidateDNS1123Subdomain(strings.TrimSpace(pod)); err != nil {
		return fmt.Errorf("invalid pod name: %w", err)
	}
	if c := strings.TrimSpace(container); c != "" {
		if err := domain.ValidateDNS1123Label(c); err != nil {
			return fmt.Errorf("invalid container name: %w", err)
		}
	}
	return nil
}

// ValidateExecInput enforces DNS-1123 pod targeting and strict length / control-character checks on command.
func ValidateExecInput(namespace, pod, container, command string) error {
	if err := ValidatePodTarget(namespace, pod, container); err != nil {
		return err
	}
	if len(command) > MaxExecCommandLen {
		return fmt.Errorf("command exceeds maximum length of %d characters", MaxExecCommandLen)
	}
	for _, r := range command {
		if r < 0x20 || r == 0x7f {
			return errors.New("command contains forbidden control characters or newlines")
		}
	}
	if strings.TrimSpace(command) == "" {
		return errors.New("command must not be empty")
	}
	return nil
}

type resolvedPodContext struct {
	Namespace    string
	PodName      string
	WorkloadName string
	Container    string
	Containers   []string
	Image        string
	MemoryLimit  string
	NodeName     string
	PodIP        string
	HasSidecar   bool
	SidecarPort  int
}

func inferWorkloadFromPod(pod string, knownDeployments []WorkloadDeployment, ns string) string {
	for _, dep := range knownDeployments {
		if dep.Namespace != ns {
			continue
		}
		if pod == dep.Name || strings.HasPrefix(pod, dep.Name+"-") {
			return dep.Name
		}
	}
	parts := strings.Split(pod, "-")
	if len(parts) >= 3 && len(parts[len(parts)-1]) == 5 && len(parts[len(parts)-2]) >= 8 && len(parts[len(parts)-2]) <= 10 {
		return strings.Join(parts[:len(parts)-2], "-")
	}
	if len(parts) >= 2 && len(parts[len(parts)-1]) <= 6 {
		return strings.Join(parts[:len(parts)-1], "-")
	}
	return pod
}

func resolvePodContext(d ClusterData, namespace, pod, requestedContainer string) resolvedPodContext {
	nodes := BuildNodes(d)
	wv := buildWorkloadsWithNodes(d, nodes)
	defaultNode := "worker-1"
	if len(nodes) > 0 {
		defaultNode = nodes[len(nodes)-1].Name
	}

	for _, wp := range wv.Pods {
		if wp.Namespace == namespace && wp.Name == pod {
			memLim := "512Mi"
			for _, dep := range wv.Deployments {
				if dep.Namespace == namespace && dep.Name == wp.WorkloadName {
					memLim = dep.MemoryLimit
					break
				}
			}
			scPort := 9090
			for _, sb := range d.Sidecars {
				if sb.Enabled && sb.Namespace == namespace && sb.WorkloadName == wp.WorkloadName && sb.MetricsPort > 0 {
					scPort = sb.MetricsPort
					break
				}
			}
			ctrs := append([]string{}, wp.Containers...)
			sel := requestedContainer
			if sel == "" && len(ctrs) > 0 {
				sel = ctrs[0]
			} else if sel != "" && !containsString(ctrs, sel) {
				ctrs = append(ctrs, sel)
			}
			return resolvedPodContext{
				Namespace:    namespace,
				PodName:      pod,
				WorkloadName: wp.WorkloadName,
				Container:    sel,
				Containers:   ctrs,
				Image:        wp.Image,
				MemoryLimit:  memLim,
				NodeName:     wp.Node,
				PodIP:        wp.IP,
				HasSidecar:   wp.HasSidecar,
				SidecarPort:  scPort,
			}
		}
	}

	inferredWorkload := inferWorkloadFromPod(pod, wv.Deployments, namespace)
	hasSidecar := false
	scPort := 9090
	for _, sb := range d.Sidecars {
		if sb.Enabled && sb.Namespace == namespace && (sb.WorkloadName == inferredWorkload || sb.WorkloadName == pod) {
			hasSidecar = true
			if sb.MetricsPort > 0 {
				scPort = sb.MetricsPort
			}
			break
		}
	}
	primaryCtr := SanitizeDNSLabel(inferredWorkload)
	ctrs := []string{primaryCtr}
	if hasSidecar && primaryCtr != sidecar.SidecarContainerName {
		ctrs = append(ctrs, sidecar.SidecarContainerName)
	}
	sel := requestedContainer
	if sel == "" {
		sel = ctrs[0]
	} else if !containsString(ctrs, sel) {
		ctrs = append(ctrs, sel)
	}

	memLim := "512Mi"
	img := fmt.Sprintf("ghcr.io/acme/%s:v1.4.2", inferredWorkload)
	for _, dep := range wv.Deployments {
		if dep.Namespace == namespace && dep.Name == inferredWorkload {
			memLim = dep.MemoryLimit
			img = dep.Image
			break
		}
	}

	return resolvedPodContext{
		Namespace:    namespace,
		PodName:      pod,
		WorkloadName: inferredWorkload,
		Container:    sel,
		Containers:   ctrs,
		Image:        img,
		MemoryLimit:  memLim,
		NodeName:     defaultNode,
		PodIP:        "10.244.1.24",
		HasSidecar:   hasSidecar,
		SidecarPort:  scPort,
	}
}

// BuildPodLogs generates structured container logs reflecting real cluster signals, incidents, proposals, and sidecar telemetry.
func BuildPodLogs(d ClusterData, opts PodLogOptions) (*PodLogsResponse, error) {
	if d.Cluster == nil {
		return nil, errors.New("cluster is required")
	}
	ns := strings.TrimSpace(opts.Namespace)
	pod := strings.TrimSpace(opts.Pod)
	reqCtr := strings.TrimSpace(opts.Container)
	if err := ValidatePodTarget(ns, pod, reqCtr); err != nil {
		return nil, err
	}

	tail := ClampTail(opts.Tail, opts.TailWasSet)
	pctx := resolvePodContext(d, ns, pod, reqCtr)
	now := d.nowUTC()
	baseTS := now.Add(-15 * time.Minute)

	var rawLines []PodLogLine
	addLine := func(ts time.Time, stream, level, msg string) {
		tsStr := ""
		if opts.Timestamps {
			tsStr = ts.UTC().Format(time.RFC3339)
		}
		rawLines = append(rawLines, PodLogLine{
			Timestamp: tsStr,
			Stream:    stream,
			Level:     level,
			Message:   msg,
		})
	}

	if pctx.Container == sidecar.SidecarContainerName {
		addLine(baseTS, "stdout", "INFO", fmt.Sprintf("opencube-observer-sidecar starting in mode=local-observer pod=%s/%s", ns, pod))
		addLine(baseTS.Add(2*time.Second), "stdout", "INFO", "security posture verified: runAsNonRoot=true readOnlyRootFilesystem=true drop=[ALL] git_creds=none llm_creds=none")
		addLine(baseTS.Add(6*time.Second), "stdout", "INFO", fmt.Sprintf("polling local workload metrics endpoint http://127.0.0.1:%d/metrics and buffering log tail", pctx.SidecarPort))
		addLine(baseTS.Add(20*time.Second), "stdout", "INFO", fmt.Sprintf("connected to in-cluster forwarder %s", sidecar.DefaultAgentForwardURL))
	} else {
		switch pctx.WorkloadName {
		case "opencube-agent":
			addLine(baseTS, "stdout", "INFO", fmt.Sprintf("opencube-agent initialized for cluster=%s (%s) with least-privilege RBAC", d.Cluster.Name, d.Cluster.ID))
			addLine(baseTS.Add(3*time.Second), "stdout", "INFO", "verified zero Git credentials and zero LLM provider keys in cluster environment")
			addLine(baseTS.Add(10*time.Second), "stdout", "INFO", "watching read-only Kubernetes events, pods, deployments, guardrailpolicies, and sidecarinjects")
			addLine(now.Add(-25*time.Second), "stdout", "INFO", "heartbeat acknowledged by OpenCube Hub (status=healthy)")
		case "argocd-application-controller":
			argoApp := d.Cluster.Name + "-workloads"
			syncSt := "Pending"
			if d.Cluster.ArgoBinding != nil {
				argoApp = d.Cluster.ArgoBinding.ApplicationName
				syncSt = d.Cluster.ArgoBinding.SyncStatus
			}
			addLine(baseTS, "stdout", "INFO", "argocd-application-controller v2.13.1 starting reconciliation workers")
			addLine(baseTS.Add(8*time.Second), "stdout", "INFO", fmt.Sprintf("reconciling Application argocd/%s (sync=%s, selfHeal=true, prune=false)", argoApp, syncSt))
		case "coredns":
			addLine(baseTS, "stdout", "INFO", ".:53")
			addLine(baseTS.Add(1*time.Second), "stdout", "INFO", "CoreDNS-1.11.3 linux/amd64, go1.22, k8s cluster.localservice discovery ready")
		default:
			addLine(baseTS, "stdout", "INFO", fmt.Sprintf("starting container %s (image=%s, memory_limit=%s) on node %s", pctx.Container, pctx.Image, pctx.MemoryLimit, pctx.NodeName))
			addLine(baseTS.Add(4*time.Second), "stdout", "INFO", fmt.Sprintf("HTTP server listening on :8080 (pod_ip=%s, readiness=/healthz)", pctx.PodIP))
			addLine(baseTS.Add(30*time.Second), "stdout", "INFO", "GET /healthz 200 OK (latency=1.4ms)")
		}

		if pctx.HasSidecar {
			addLine(baseTS.Add(12*time.Second), "stdout", "INFO", fmt.Sprintf("[sidecar:%s] local observer attached (metrics_port=%d, forwarding to opencube-agent)", sidecar.SidecarContainerName, pctx.SidecarPort))
		}
	}

	// Append real ingested signals for this workload (chronological order: Signals in store are newest-first)
	for i := len(d.Signals) - 1; i >= 0; i-- {
		sig := d.Signals[i]
		if sig.Namespace != ns || (sig.ResourceName != pctx.WorkloadName && sig.ResourceName != pod) {
			continue
		}
		lvl := "WARN"
		stream := "stderr"
		if sig.Severity == domain.SeverityCritical || sig.Severity == domain.SeverityHigh || sig.Type == "OOMKilled" || sig.Type == "CrashLoopBackOff" {
			lvl = "ERROR"
		} else if sig.Severity == domain.SeverityInfo || sig.Severity == domain.SeverityLow {
			lvl = "INFO"
			stream = "stdout"
		}
		prefix := fmt.Sprintf("[%s/%s]", sig.Source, sig.Type)
		if pctx.Container == sidecar.SidecarContainerName {
			prefix = fmt.Sprintf("[observer->agent %s]", sig.Type)
		}
		addLine(sig.ObservedAt, stream, lvl, fmt.Sprintf("%s %s", prefix, sig.Message))
	}

	// Append active incident & RCA context
	for i := len(d.Incidents) - 1; i >= 0; i-- {
		inc := d.Incidents[i]
		if inc.Namespace != ns || (inc.ResourceName != pctx.WorkloadName && inc.ResourceName != pod) {
			continue
		}
		if inc.Status != "resolved" {
			addLine(inc.UpdatedAt, "stderr", "ERROR", fmt.Sprintf("active incident %s (%s, status=%s, signals=%d): %s", inc.ID, inc.SignalType, inc.Status, inc.SignalCount, inc.Summary))
		} else {
			addLine(inc.UpdatedAt, "stdout", "INFO", fmt.Sprintf("incident %s (%s) marked resolved after GitOps reconciliation", inc.ID, inc.SignalType))
		}
		if inc.RCA != nil {
			addLine(inc.RCA.AnalyzedAt, "stdout", "WARN", fmt.Sprintf("hub-rca (%s/%s, confidence=%.0f%%): %s — recommended=%s", inc.RCA.Provider, inc.RCA.Model, inc.RCA.Confidence*100, inc.RCA.RootCause, inc.RCA.RecommendedAction))
		}
	}

	// Append GitOps proposal trace for this workload
	for i := len(d.Proposals) - 1; i >= 0; i-- {
		pr := d.Proposals[i]
		if pr.Namespace != ns || (pr.ResourceName != pctx.WorkloadName && pr.ResourceName != pod) {
			continue
		}
		lvl := "INFO"
		stream := "stdout"
		if pr.Status == domain.ProposalStatusDenied || pr.Status == domain.ProposalStatusFailed {
			lvl = "WARN"
			stream = "stderr"
		}
		addLine(pr.UpdatedAt, stream, lvl, fmt.Sprintf("gitops-proposal %s (%s, effect=%s, status=%s): %s", pr.ID, pr.Action, pr.Effect, pr.Status, pr.Title))
	}

	// Apply case-insensitive substring search filter
	searchLower := strings.ToLower(strings.TrimSpace(opts.Search))
	filtered := make([]PodLogLine, 0, len(rawLines))
	for _, line := range rawLines {
		if searchLower != "" {
			haystack := strings.ToLower(line.Level + " " + line.Stream + " " + line.Message)
			if !strings.Contains(haystack, searchLower) {
				continue
			}
		}
		filtered = append(filtered, line)
	}

	if len(filtered) > tail {
		filtered = filtered[len(filtered)-tail:]
	}

	return &PodLogsResponse{
		ClusterID:  d.Cluster.ID,
		Namespace:  ns,
		Pod:        pod,
		Container:  pctx.Container,
		Containers: pctx.Containers,
		HasSidecar: pctx.HasSidecar,
		Lines:      filtered,
	}, nil
}

var forbiddenShellMeta = []string{
	";", "&&", "||", "|", "`", "$(", "${", ">", "<",
}

func containsShellMetacharacters(cmd string) (string, bool) {
	for _, tok := range forbiddenShellMeta {
		if strings.Contains(cmd, tok) {
			return tok, true
		}
	}
	// Also reject standalone background operator '&'
	if strings.Contains(cmd, "&") {
		return "&", true
	}
	return "", false
}

func tokenizeCommand(raw string) ([]string, error) {
	var tokens []string
	var cur strings.Builder
	var quote rune
	inToken := false

	for _, r := range raw {
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			continue
		}
		switch r {
		case '\'', '"':
			quote = r
			inToken = true
		case ' ':
			if inToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteRune(r)
			inToken = true
		}
	}
	if quote != 0 {
		return nil, errors.New("unterminated quote in command")
	}
	if inToken {
		tokens = append(tokens, cur.String())
	}
	return tokens, nil
}

var sensitiveExecPathSubstrings = []string{
	"/var/run/secrets",
	"/run/secrets",
	"serviceaccount/token",
	"/etc/shadow",
	"/etc/kubernetes",
	".kube/config",
	"id_rsa",
	".pem",
	"/root",
	"/proc/1/environ",
}

func formatExecDenyReason(detail string) string {
	if strings.TrimSpace(detail) == "" {
		return GuardrailExecDenyReason
	}
	return fmt.Sprintf("%s (%s)", GuardrailExecDenyReason, detail)
}

// EvaluatePodExecCommand enforces OpenCube's Runtime-Allowlist Guardrail policy as a pure function
// shared by both Hub (pre-tunnel gate) and Agent (in-cluster defense-in-depth gate).
func EvaluatePodExecCommand(command string, sidecarPort int) ([]string, string, bool) {
	if len(command) > MaxExecCommandLen {
		return nil, formatExecDenyReason(fmt.Sprintf("command exceeds maximum length of %d characters", MaxExecCommandLen)), false
	}
	for _, r := range command {
		if r < 0x20 || r == 0x7f {
			return nil, formatExecDenyReason("command contains forbidden control characters or newlines"), false
		}
	}
	trimmedCmd := strings.TrimSpace(command)
	if trimmedCmd == "" {
		return nil, formatExecDenyReason("command must not be empty"), false
	}
	if meta, bad := containsShellMetacharacters(trimmedCmd); bad {
		return nil, formatExecDenyReason(fmt.Sprintf("shell chaining/redirection operator %q is forbidden", meta)), false
	}

	tokens, err := tokenizeCommand(trimmedCmd)
	if err != nil || len(tokens) == 0 {
		return nil, formatExecDenyReason("unparseable shell syntax"), false
	}

	for _, tok := range tokens {
		lowerTok := strings.ToLower(tok)
		for _, forbidden := range sensitiveExecPathSubstrings {
			if strings.Contains(lowerTok, forbidden) {
				return nil, formatExecDenyReason(fmt.Sprintf("access to path %q is restricted by Guardrails", tok)), false
			}
		}
	}

	bin := tokens[0]
	args := tokens[1:]

	switch bin {
	case "help":
		if len(args) > 0 {
			return nil, formatExecDenyReason("unexpected arguments to help"), false
		}
		return tokens, "", true

	case "whoami":
		if len(args) > 0 {
			return nil, formatExecDenyReason("unexpected arguments to whoami"), false
		}
		return tokens, "", true

	case "id":
		if !allFlagsIn(args, "-u", "-g", "-un", "-gn") {
			return nil, formatExecDenyReason("unsupported arguments to id"), false
		}
		return tokens, "", true

	case "hostname":
		if !allFlagsIn(args, "-i", "-f", "-s") {
			return nil, formatExecDenyReason("unsupported arguments to hostname"), false
		}
		return tokens, "", true

	case "pwd":
		if len(args) > 0 {
			return nil, formatExecDenyReason("unexpected arguments to pwd"), false
		}
		return tokens, "", true

	case "uname":
		if !allFlagsIn(args, "-a", "-r", "-s", "-m", "-n") {
			return nil, formatExecDenyReason("unsupported arguments to uname"), false
		}
		return tokens, "", true

	case "uptime":
		if !allFlagsIn(args, "-p", "-s") {
			return nil, formatExecDenyReason("unsupported arguments to uptime"), false
		}
		return tokens, "", true

	case "date":
		if !allFlagsIn(args, "-u", "-R", "-Iseconds") {
			return nil, formatExecDenyReason("date setting or unsupported format arguments are forbidden"), false
		}
		return tokens, "", true

	case "env", "printenv":
		if len(args) == 0 {
			return tokens, "", true
		}
		if bin == "printenv" && len(args) == 1 && isEnvKeyName(args[0]) {
			if IsSensitiveEnv(args[0], "") {
				return nil, formatExecDenyReason(fmt.Sprintf("reading sensitive environment variable %q is forbidden", args[0])), false
			}
			return tokens, "", true
		}
		return nil, formatExecDenyReason("env command execution or environment mutation is forbidden"), false

	case "ps":
		if !allFlagsIn(args, "aux", "-ef", "-e", "-f", "-aux", "ax") {
			return nil, formatExecDenyReason("unsupported arguments to ps"), false
		}
		return tokens, "", true

	case "top":
		allowedTop := len(args) == 0 ||
			(len(args) == 1 && args[0] == "-bn1") ||
			(len(args) == 3 && args[0] == "-b" && args[1] == "-n" && args[2] == "1")
		if !allowedTop {
			return nil, formatExecDenyReason("interactive or mutating top flags are forbidden"), false
		}
		return tokens, "", true

	case "free":
		if !allFlagsIn(args, "-m", "-h", "-g", "-k", "-b") {
			return nil, formatExecDenyReason("unsupported arguments to free"), false
		}
		return tokens, "", true

	case "df":
		if !allFlagsIn(args, "-h", "-k", "-m", "-T", "-hT") {
			return nil, formatExecDenyReason("unsupported arguments to df"), false
		}
		return tokens, "", true

	case "ls":
		pathSeen := false
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				if !allFlagsIn([]string{a}, "-l", "-a", "-la", "-al", "-lh", "-lah", "-1") {
					return nil, formatExecDenyReason(fmt.Sprintf("unsupported ls flag %q", a)), false
				}
				continue
			}
			if pathSeen {
				return nil, formatExecDenyReason("ls accepts at most one allowlisted diagnostic path"), false
			}
			pathSeen = true
			if strings.Contains(a, "..") {
				return nil, formatExecDenyReason(fmt.Sprintf("access to path %q is restricted by Guardrails", a)), false
			}
			switch a {
			case ".", "/app", "/", "/tmp", "/etc", "/var", "/var/log":
			default:
				return nil, formatExecDenyReason(fmt.Sprintf("ls path %q is outside diagnostic allowlist", a)), false
			}
		}
		return tokens, "", true

	case "cat":
		if len(args) != 1 {
			return nil, formatExecDenyReason("cat requires a single allowlisted diagnostic file path"), false
		}
		switch args[0] {
		case "/etc/os-release", "/proc/meminfo", "/proc/uptime", "/proc/loadavg", "/etc/resolv.conf", "/etc/hosts":
			return tokens, "", true
		default:
			return nil, formatExecDenyReason(fmt.Sprintf("file %q is not in the read-only diagnostic allowlist", args[0])), false
		}

	case "netstat", "ss":
		if !allFlagsIn(args, "-tuln", "-tulpn", "-an", "-s", "-rn", "-plant", "-ntlp") {
			return nil, formatExecDenyReason(fmt.Sprintf("unsupported arguments to %s", bin)), false
		}
		return tokens, "", true

	case "curl":
		targetURL := ""
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				if !allFlagsIn([]string{a}, "-s", "-S", "-sS", "-f", "-i", "-I", "--silent", "--fail") {
					return nil, formatExecDenyReason(fmt.Sprintf("curl flag %q is forbidden in read-only diagnostic mode", a)), false
				}
				continue
			}
			if targetURL != "" {
				return nil, formatExecDenyReason("multiple URLs in curl are forbidden"), false
			}
			targetURL = a
		}
		if isAllowlistedLoopbackDiagURL(targetURL, sidecarPort) {
			return tokens, "", true
		}
		return nil, formatExecDenyReason("curl is restricted to loopback /healthz and /metrics endpoints"), false

	case "wget":
		targetURL := ""
		stdoutOnly := false
		for i := 0; i < len(args); i++ {
			a := args[i]
			switch {
			case a == "-qO-" || a == "-O-":
				stdoutOnly = true
			case a == "-O":
				if i+1 >= len(args) || args[i+1] != "-" {
					return nil, formatExecDenyReason("wget -O must write strictly to stdout (-O -)"), false
				}
				stdoutOnly = true
				i++ // consume "-"
			case a == "-q" || a == "--quiet" || a == "--max-redirect=0":
				// safe read-only flag
			case strings.HasPrefix(a, "-"):
				return nil, formatExecDenyReason(fmt.Sprintf("wget flag %q is forbidden in read-only diagnostic mode", a)), false
			default:
				if targetURL != "" {
					return nil, formatExecDenyReason("multiple URLs in wget are forbidden"), false
				}
				targetURL = a
			}
		}
		if !stdoutOnly {
			return nil, formatExecDenyReason("wget must specify stdout-only output (-qO- or -O -) to prevent container filesystem writes"), false
		}
		if isAllowlistedLoopbackDiagURL(targetURL, sidecarPort) {
			return tokens, "", true
		}
		return nil, formatExecDenyReason("wget is restricted to loopback /healthz and /metrics endpoints"), false

	case "echo":
		for _, a := range args {
			if strings.ContainsAny(a, `$*\()!~`) {
				return nil, formatExecDenyReason("shell expansion or escape characters are forbidden in echo"), false
			}
		}
		return tokens, "", true

	default:
		return nil, formatExecDenyReason(fmt.Sprintf("command %q is not in the runtime diagnostic allowlist", bin)), false
	}
}

func isAllowlistedLoopbackDiagURL(targetURL string, sidecarPort int) bool {
	switch targetURL {
	case "http://localhost:8080/healthz", "localhost:8080/healthz",
		"http://127.0.0.1:8080/healthz", "127.0.0.1:8080/healthz",
		"http://localhost:9090/metrics", "localhost:9090/metrics",
		"http://127.0.0.1:9090/metrics", "127.0.0.1:9090/metrics":
		return true
	}
	if sidecarPort > 0 && isSidecarMetricsURL(targetURL, sidecarPort) {
		return true
	}
	return false
}

// EvaluatePodExec evaluates a diagnostic command against OpenCube's Runtime-Allowlist Guardrail boundary (Spec §6.1).
// Allowlisted read-only diagnostic commands execute against the pod diagnostic context with exit_code 0;
// any mutating, destructive, unauthorized, or shell-chained command is denied with exit_code 126.
func EvaluatePodExec(d ClusterData, namespace, pod, container, command string) (*PodExecResponse, error) {
	if d.Cluster == nil {
		return nil, errors.New("cluster is required")
	}
	if err := ValidateExecInput(namespace, pod, container, command); err != nil {
		return nil, err
	}

	ns := strings.TrimSpace(namespace)
	podName := strings.TrimSpace(pod)
	reqCtr := strings.TrimSpace(container)
	trimmedCmd := strings.TrimSpace(command)
	pctx := resolvePodContext(d, ns, podName, reqCtr)
	now := d.nowUTC()

	denyResp := func(reason string) *PodExecResponse {
		return &PodExecResponse{
			ClusterID:       d.Cluster.ID,
			Namespace:       ns,
			Pod:             podName,
			Container:       pctx.Container,
			Command:         trimmedCmd,
			Allowed:         false,
			GuardrailEffect: domain.PolicyEffectDeny,
			ExitCode:        126,
			Stderr:          "opencube-guardrails [DENY]: " + reason,
			Reason:          reason,
			ExecutedAt:      now,
		}
	}

	allowResp := func(stdout string) *PodExecResponse {
		return &PodExecResponse{
			ClusterID:       d.Cluster.ID,
			Namespace:       ns,
			Pod:             podName,
			Container:       pctx.Container,
			Command:         trimmedCmd,
			Allowed:         true,
			GuardrailEffect: domain.PolicyEffectRuntimeAllowlist,
			ExitCode:        0,
			Stdout:          stdout,
			Reason:          "permitted by OpenCube Runtime-Allowlist Guardrail (read-only pod diagnostics)",
			ExecutedAt:      now,
		}
	}

	sidecarPort := 0
	if pctx.HasSidecar && pctx.SidecarPort > 0 {
		sidecarPort = pctx.SidecarPort
	}
	tokens, denyReason, allowed := EvaluatePodExecCommand(trimmedCmd, sidecarPort)
	if !allowed {
		return denyResp(denyReason), nil
	}

	_, osImg, _ := resolveDistroDefaults(d.Cluster)

	hasOOM := false
	hasUnhealthy := false
	for _, inc := range d.Incidents {
		if inc.Status == "resolved" || inc.Namespace != ns || inc.ResourceName != pctx.WorkloadName {
			continue
		}
		if inc.SignalType == "OOMKilled" || inc.SignalType == "HighMemorySaturation" {
			hasOOM = true
		}
		if inc.SignalType == "ProbeUnhealthy" || inc.SignalType == "CrashLoopBackOff" {
			hasUnhealthy = true
		}
	}

	bin := tokens[0]
	args := tokens[1:]

	switch bin {
	case "help":
		return allowResp(strings.Join([]string{
			"OpenCube Guarded Diagnostic Shell (Runtime-Allowlist §6.1)",
			"Allowlisted read-only commands:",
			"  help, whoami, id, hostname, pwd, uname [-a], uptime, date, env, printenv",
			"  ps [aux|-ef], top [-bn1], free [-m|-h], df [-h], ls [-la] [/app|/tmp|/etc]",
			"  cat /etc/os-release | /proc/meminfo | /etc/resolv.conf",
			"  netstat [-tuln], ss [-tuln], curl [-s] http://localhost:8080/healthz, echo <msg>",
			"Note: All live cluster/pod mutations are blocked — submit desired-state changes via GitOps PR.",
		}, "\n")), nil

	case "whoami":
		return allowResp("nonroot"), nil

	case "id":
		return allowResp("uid=65532(nonroot) gid=65532(nonroot) groups=65532(nonroot)"), nil

	case "hostname":
		if len(args) == 1 && args[0] == "-i" {
			return allowResp(pctx.PodIP), nil
		}
		return allowResp(podName), nil

	case "pwd":
		return allowResp("/app"), nil

	case "uname":
		if len(args) == 0 || containsString(args, "-s") && len(args) == 1 {
			return allowResp("Linux"), nil
		}
		return allowResp(fmt.Sprintf("Linux %s 6.6.58-opencube #1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux", podName)), nil

	case "uptime":
		return allowResp(fmt.Sprintf(" %s up 14 days,  6:42,  0 users,  load average: 0.38, 0.44, 0.41", now.Format("15:04:05"))), nil

	case "date":
		return allowResp(now.Format(time.UnixDate)), nil

	case "env", "printenv":
		envMap := map[string]string{
			"PATH":                     "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"HOME":                     "/nonexistent",
			"USER":                     "nonroot",
			"HOSTNAME":                 podName,
			"POD_NAME":                 podName,
			"POD_NAMESPACE":            ns,
			"POD_IP":                   pctx.PodIP,
			"KUBERNETES_SERVICE_HOST":  "10.96.0.1",
			"KUBERNETES_SERVICE_PORT":  "443",
			"OPENCUBE_CLUSTER_ID":      d.Cluster.ID,
			"OPENCUBE_GIT_CREDENTIALS": "none",
			"OPENCUBE_LLM_CREDENTIALS": "none",
		}
		if len(args) == 0 {
			lines := []string{
				"HOSTNAME=" + envMap["HOSTNAME"],
				"POD_NAME=" + envMap["POD_NAME"],
				"POD_NAMESPACE=" + envMap["POD_NAMESPACE"],
				"POD_IP=" + envMap["POD_IP"],
				"USER=" + envMap["USER"],
				"KUBERNETES_SERVICE_HOST=10.96.0.1",
				"KUBERNETES_SERVICE_PORT=443",
				"OPENCUBE_CLUSTER_ID=" + d.Cluster.ID,
				"OPENCUBE_GIT_CREDENTIALS=none",
				"OPENCUBE_LLM_CREDENTIALS=none",
				"PATH=" + envMap["PATH"],
			}
			return allowResp(strings.Join(lines, "\n")), nil
		}
		if val, ok := envMap[args[0]]; ok {
			return allowResp(val), nil
		}
		return allowResp(""), nil

	case "ps":
		memPct := "4.2"
		rss := "88420"
		if hasOOM {
			memPct = "94.8"
			rss = "498120"
		}
		lines := []string{
			"PID   USER     TIME  %CPU %MEM    RSS COMMAND",
			fmt.Sprintf("  1   nonroot  1:24   1.8 %s %s /app/%s --port=8080", memPct, rss, pctx.WorkloadName),
			" 42   nonroot  0:00   0.0  0.1   2140 ps " + strings.Join(args, " "),
		}
		return allowResp(strings.Join(lines, "\n")), nil

	case "top":
		cpuLine := "%Cpu(s):  6.4 us,  1.8 sy,  0.0 ni, 91.5 id,  0.2 wa"
		memLine := "MiB Mem :  16384.0 total,   7240.4 free,   5120.8 used,   4022.8 buff/cache"
		if hasOOM {
			memLine = "MiB Mem :  16384.0 total,    412.0 free,  14980.2 used,    991.8 buff/cache"
		}
		return allowResp(strings.Join([]string{
			fmt.Sprintf("top - %s up 14 days,  6:42,  load average: 0.38, 0.44, 0.41", now.Format("15:04:05")),
			"Tasks:   2 total,   1 running,   1 sleeping,   0 stopped,   0 zombie",
			cpuLine,
			memLine,
			"",
			"  PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND",
			fmt.Sprintf("    1 nonroot   20   0  728400  88420  24100 S   1.8   4.2   1:24.18 %s", pctx.WorkloadName),
		}, "\n")), nil

	case "free":
		if containsString(args, "-h") {
			used := "5.0Gi"
			avail := "10.8Gi"
			if hasOOM {
				used = "14.6Gi"
				avail = "620Mi"
			}
			return allowResp(strings.Join([]string{
				"               total        used        free      shared  buff/cache   available",
				fmt.Sprintf("Mem:            16Gi       %5s       6.2Gi        48Mi       4.8Gi       %5s", used, avail),
				"Swap:             0B          0B          0B",
			}, "\n")), nil
		}
		used := "5120"
		freeMem := "7240"
		avail := "11020"
		if hasOOM {
			used = "14980"
			freeMem = "412"
			avail = "620"
		}
		return allowResp(strings.Join([]string{
			"               total        used        free      shared  buff/cache   available",
			fmt.Sprintf("Mem:           16384       %5s       %5s          48        4023       %5s", used, freeMem, avail),
			"Swap:              0           0           0",
		}, "\n")), nil

	case "df":
		return allowResp(strings.Join([]string{
			"Filesystem      Size  Used Avail Use% Mounted on",
			"overlay          80G   24G   56G  30% / (ro,readOnlyRootFilesystem)",
			"tmpfs            64M     0   64M   0% /dev",
			"tmpfs            16M  128K   16M   1% /tmp",
		}, "\n")), nil

	case "ls":
		targetDir := "/app"
		for _, a := range args {
			if !strings.HasPrefix(a, "-") {
				targetDir = a
				break
			}
		}
		switch targetDir {
		case "/":
			return allowResp("bin  etc  lib  proc  tmp  usr  var"), nil
		case "/etc":
			return allowResp("hosts  os-release  resolv.conf"), nil
		case "/var":
			return allowResp("cache  lib  log  run  tmp"), nil
		case "/var/log":
			return allowResp(fmt.Sprintf("%s.log  containers  pods", pctx.WorkloadName)), nil
		case "/tmp":
			return allowResp("diagnostics.sock"), nil
		default:
			return allowResp(fmt.Sprintf("total 28416\n-r-xr-xr-x 1 root root 29081600 Nov 28 00:00 %s\n-r--r--r-- 1 root root     1420 Nov 28 00:00 config.yaml", pctx.WorkloadName)), nil
		}

	case "cat":
		switch args[0] {
		case "/etc/os-release":
			return allowResp(strings.Join([]string{
				fmt.Sprintf("PRETTY_NAME=%q", osImg),
				"NAME=\"Linux\"",
				"ID=linux",
				"HOME_URL=\"https://opencube.io/\"",
			}, "\n")), nil
		case "/proc/meminfo":
			memAvail := "11284480 kB"
			if hasOOM {
				memAvail = "634880 kB"
			}
			return allowResp(strings.Join([]string{
				"MemTotal:       16777216 kB",
				"MemFree:         7413760 kB",
				"MemAvailable:   " + memAvail,
				"Buffers:          412800 kB",
				"Cached:          3706880 kB",
				fmt.Sprintf("ContainerLimit: %s", pctx.MemoryLimit),
			}, "\n")), nil
		case "/proc/uptime":
			return allowResp("1233720.42 4829104.18"), nil
		case "/proc/loadavg":
			return allowResp("0.38 0.44 0.41 1/148 42"), nil
		case "/etc/resolv.conf":
			return allowResp(fmt.Sprintf("search %s.svc.cluster.local svc.cluster.local cluster.local\nnameserver 10.96.0.10\noptions ndots:5", ns)), nil
		default:
			return allowResp(fmt.Sprintf("127.0.0.1\tlocalhost\n%s\t%s", pctx.PodIP, podName)), nil
		}

	case "netstat", "ss":
		rows := []string{
			"Netid  State   Recv-Q  Send-Q  Local Address:Port   Peer Address:Port",
			"tcp    LISTEN  0       128     0.0.0.0:8080         0.0.0.0:*",
		}
		if pctx.HasSidecar {
			rows = append(rows, fmt.Sprintf("tcp    LISTEN  0       128     127.0.0.1:%d       0.0.0.0:*", pctx.SidecarPort))
		}
		return allowResp(strings.Join(rows, "\n")), nil

	case "curl", "wget":
		targetURL := ""
		for _, a := range args {
			if a != "-" && !strings.HasPrefix(a, "-") {
				targetURL = a
				break
			}
		}
		switch targetURL {
		case "http://localhost:8080/healthz", "localhost:8080/healthz",
			"http://127.0.0.1:8080/healthz", "127.0.0.1:8080/healthz":
			if hasUnhealthy || hasOOM {
				return allowResp(fmt.Sprintf(`{"status":"degraded","pod":%q,"namespace":%q,"memory_limit":%q,"checks":{"upstream":"ok","pressure":"elevated"}}`, podName, ns, pctx.MemoryLimit)), nil
			}
			return allowResp(fmt.Sprintf(`{"status":"ok","pod":%q,"namespace":%q,"container":%q}`, podName, ns, pctx.Container)), nil
		case "http://localhost:9090/metrics", "localhost:9090/metrics",
			"http://127.0.0.1:9090/metrics", "127.0.0.1:9090/metrics":
			return allowResp(fmt.Sprintf("# TYPE opencube_workload_up gauge\nopencube_workload_up{namespace=%q,pod=%q} 1", ns, podName)), nil
		default:
			return allowResp(fmt.Sprintf("# TYPE opencube_workload_up gauge\nopencube_workload_up{namespace=%q,pod=%q,port=\"%d\"} 1", ns, podName, pctx.SidecarPort)), nil
		}

	case "echo":
		return allowResp(strings.Join(args, " ")), nil

	default:
		return denyResp(formatExecDenyReason(fmt.Sprintf("command %q is not in the runtime diagnostic allowlist", bin))), nil
	}
}

func allFlagsIn(args []string, allowed ...string) bool {
	for _, a := range args {
		if !containsString(allowed, a) {
			return false
		}
	}
	return true
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func isSidecarMetricsURL(u string, port int) bool {
	return u == fmt.Sprintf("http://localhost:%d/metrics", port) ||
		u == fmt.Sprintf("localhost:%d/metrics", port) ||
		u == fmt.Sprintf("http://127.0.0.1:%d/metrics", port) ||
		u == fmt.Sprintf("127.0.0.1:%d/metrics", port)
}

func isEnvKeyName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_') {
			return false
		}
	}
	return true
}
