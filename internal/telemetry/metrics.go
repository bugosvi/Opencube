package telemetry

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const PrometheusContentType = "text/plain; version=0.0.4; charset=utf-8"

var (
	DefaultHTTPBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0}
	DefaultRCABuckets  = []float64{0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0}
)

type metricType string

const (
	typeCounter   metricType = "counter"
	typeGauge     metricType = "gauge"
	typeHistogram metricType = "histogram"
)

type labelPair struct {
	Name  string
	Value string
}

type sample struct {
	labels []labelPair
	value  float64
}

type histogramSample struct {
	labels  []labelPair
	buckets []float64
	counts  []uint64 // per-bucket counts (non-cumulative internally; rendered cumulatively)
	sum     float64
	count   uint64
}

type metricFamily struct {
	name       string
	help       string
	mtype      metricType
	buckets    []float64
	samples    map[string]*sample
	histograms map[string]*histogramSample
	dynGaugeFn func() float64
}

// Registry is a zero-dependency, concurrency-safe Prometheus 0.0.4 metrics registry.
type Registry struct {
	mu       sync.RWMutex
	families map[string]*metricFamily
}

func NewRegistry() *Registry {
	r := &Registry{
		families: make(map[string]*metricFamily),
	}
	r.registerFamily("opencube_build_info", "OpenCube Hub build and runtime metadata.", typeGauge, nil)
	r.registerFamily("opencube_http_requests_total", "Total HTTP requests served by OpenCube Hub.", typeCounter, nil)
	r.registerFamily("opencube_http_request_duration_seconds", "HTTP request duration in seconds.", typeHistogram, DefaultHTTPBuckets)
	r.registerFamily("opencube_signals_ingested_total", "Total normalized workload signals ingested.", typeCounter, nil)
	r.registerFamily("opencube_guardrail_decisions_total", "Total Guardrails policy evaluation decisions.", typeCounter, nil)
	r.registerFamily("opencube_proposals_total", "Total GitOps remediation proposals by lifecycle outcome.", typeCounter, nil)
	r.registerFamily("opencube_agent_tunnels_active", "Current number of connected spoke cluster reverse tunnels.", typeGauge, nil)
	r.registerFamily("opencube_llm_rca_invocations_total", "Total Hub LLM/deterministic RCA invocations.", typeCounter, nil)
	r.registerFamily("opencube_llm_rca_duration_seconds", "Duration of Hub RCA investigations in seconds.", typeHistogram, DefaultRCABuckets)
	r.registerFamily("opencube_audit_events_total", "Total immutable audit events appended.", typeCounter, nil)
	r.registerFamily("opencube_chatops_notifications_total", "Total ChatOps webhook notifications processed.", typeCounter, nil)
	return r
}

func (r *Registry) registerFamily(name, help string, mtype metricType, buckets []float64) {
	f := &metricFamily{
		name:       name,
		help:       help,
		mtype:      mtype,
		samples:    make(map[string]*sample),
		histograms: make(map[string]*histogramSample),
	}
	if len(buckets) > 0 {
		f.buckets = append([]float64(nil), buckets...)
		sort.Float64s(f.buckets)
	}
	r.families[name] = f
}

func canonicalLabels(kv ...string) ([]labelPair, string) {
	if len(kv) == 0 {
		return nil, ""
	}
	pairs := make([]labelPair, 0, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		pairs = append(pairs, labelPair{Name: kv[i], Value: kv[i+1]})
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].Name < pairs[j].Name })
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('\x00')
		}
		b.WriteString(p.Name)
		b.WriteByte('=')
		b.WriteString(p.Value)
	}
	return pairs, b.String()
}

func (r *Registry) IncCounter(name string, delta float64, labelKV ...string) {
	if r == nil || delta < 0 || math.IsNaN(delta) || math.IsInf(delta, 0) {
		return
	}
	pairs, key := canonicalLabels(labelKV...)
	r.mu.Lock()
	defer r.mu.Unlock()
	fam, ok := r.families[name]
	if !ok || fam.mtype != typeCounter {
		return
	}
	s, exists := fam.samples[key]
	if !exists {
		s = &sample{labels: pairs}
		fam.samples[key] = s
	}
	s.value += delta
}

func (r *Registry) SetGauge(name string, val float64, labelKV ...string) {
	if r == nil || math.IsNaN(val) {
		return
	}
	pairs, key := canonicalLabels(labelKV...)
	r.mu.Lock()
	defer r.mu.Unlock()
	fam, ok := r.families[name]
	if !ok || fam.mtype != typeGauge {
		return
	}
	s, exists := fam.samples[key]
	if !exists {
		s = &sample{labels: pairs}
		fam.samples[key] = s
	}
	s.value = val
}

func (r *Registry) ObserveHistogram(name string, val float64, labelKV ...string) {
	if r == nil || math.IsNaN(val) || val < 0 {
		return
	}
	pairs, key := canonicalLabels(labelKV...)
	r.mu.Lock()
	defer r.mu.Unlock()
	fam, ok := r.families[name]
	if !ok || fam.mtype != typeHistogram {
		return
	}
	hs, exists := fam.histograms[key]
	if !exists {
		hs = &histogramSample{
			labels:  pairs,
			buckets: fam.buckets,
			counts:  make([]uint64, len(fam.buckets)),
		}
		fam.histograms[key] = hs
	}
	for i, bound := range hs.buckets {
		if val <= bound {
			hs.counts[i]++
			break
		}
	}
	hs.sum += val
	hs.count++
}

// --- Domain-specific convenience hooks ---

func (r *Registry) SetBuildInfo(version, hubMode, dbDriver string) {
	r.SetGauge("opencube_build_info", 1, "version", version, "hub_mode", hubMode, "db_driver", dbDriver)
}

func (r *Registry) SetTunnelCountFunc(fn func() int) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if fam, ok := r.families["opencube_agent_tunnels_active"]; ok {
		if fn == nil {
			fam.dynGaugeFn = nil
		} else {
			fam.dynGaugeFn = func() float64 { return float64(fn()) }
		}
	}
}

func (r *Registry) RecordSignalIngested(source, signalType, severity string) {
	r.IncCounter("opencube_signals_ingested_total", 1, "source", nonEmpty(source, "unknown"), "signal_type", nonEmpty(signalType, "unknown"), "severity", nonEmpty(severity, "unknown"))
}

func (r *Registry) RecordGuardrailDecision(effect string) {
	r.IncCounter("opencube_guardrail_decisions_total", 1, "effect", nonEmpty(effect, "unknown"))
}

func (r *Registry) RecordProposalOutcome(outcome string) {
	r.IncCounter("opencube_proposals_total", 1, "outcome", nonEmpty(outcome, "unknown"))
}

func (r *Registry) RecordLLMRCA(provider, mode, outcome string, dur time.Duration) {
	prov := nonEmpty(provider, "deterministic")
	r.IncCounter("opencube_llm_rca_invocations_total", 1, "provider", prov, "mode", nonEmpty(mode, "deterministic"), "outcome", nonEmpty(outcome, "ok"))
	r.ObserveHistogram("opencube_llm_rca_duration_seconds", dur.Seconds(), "provider", prov)
}

func (r *Registry) RecordAuditEvent(action string) {
	r.IncCounter("opencube_audit_events_total", 1, "action", nonEmpty(action, "unknown"))
}

func (r *Registry) RecordChatOps(provider, outcome string) {
	r.IncCounter("opencube_chatops_notifications_total", 1, "provider", nonEmpty(provider, "generic"), "outcome", nonEmpty(outcome, "ok"))
}

func nonEmpty(v, fallback string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return fallback
	}
	return v
}

// --- Prometheus Text Exposition Format 0.0.4 Renderer ---

func escapeLabelValue(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func formatLabels(pairs []labelPair, extra ...labelPair) string {
	total := len(pairs) + len(extra)
	if total == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	idx := 0
	for _, p := range pairs {
		if idx > 0 {
			b.WriteByte(',')
		}
		b.WriteString(p.Name)
		b.WriteString(`="`)
		b.WriteString(escapeLabelValue(p.Value))
		b.WriteByte('"')
		idx++
	}
	for _, p := range extra {
		if idx > 0 {
			b.WriteByte(',')
		}
		b.WriteString(p.Name)
		b.WriteString(`="`)
		b.WriteString(escapeLabelValue(p.Value))
		b.WriteByte('"')
		idx++
	}
	b.WriteByte('}')
	return b.String()
}

func formatFloat(v float64) string {
	if math.IsInf(v, 1) {
		return "+Inf"
	}
	if math.IsInf(v, -1) {
		return "-Inf"
	}
	if math.IsNaN(v) {
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

func (r *Registry) RenderPrometheus(w io.Writer) error {
	r.mu.RLock()
	names := make([]string, 0, len(r.families))
	for name := range r.families {
		names = append(names, name)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	for _, name := range names {
		fam := r.families[name]
		fmt.Fprintf(&buf, "# HELP %s %s\n", fam.name, fam.help)
		fmt.Fprintf(&buf, "# TYPE %s %s\n", fam.name, fam.mtype)

		switch fam.mtype {
		case typeCounter, typeGauge:
			if fam.dynGaugeFn != nil {
				fmt.Fprintf(&buf, "%s %s\n", fam.name, formatFloat(fam.dynGaugeFn()))
				continue
			}
			keys := make([]string, 0, len(fam.samples))
			for k := range fam.samples {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				s := fam.samples[k]
				fmt.Fprintf(&buf, "%s%s %s\n", fam.name, formatLabels(s.labels), formatFloat(s.value))
			}

		case typeHistogram:
			keys := make([]string, 0, len(fam.histograms))
			for k := range fam.histograms {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				hs := fam.histograms[k]
				var cumulative uint64
				for i, bound := range hs.buckets {
					cumulative += hs.counts[i]
					fmt.Fprintf(&buf, "%s_bucket%s %d\n", fam.name, formatLabels(hs.labels, labelPair{Name: "le", Value: formatFloat(bound)}), cumulative)
				}
				fmt.Fprintf(&buf, "%s_bucket%s %d\n", fam.name, formatLabels(hs.labels, labelPair{Name: "le", Value: "+Inf"}), hs.count)
				fmt.Fprintf(&buf, "%s_sum%s %s\n", fam.name, formatLabels(hs.labels), formatFloat(hs.sum))
				fmt.Fprintf(&buf, "%s_count%s %d\n", fam.name, formatLabels(hs.labels), hs.count)
			}
		}
	}
	r.mu.RUnlock()

	_, err := w.Write(buf.Bytes())
	return err
}

// Handler returns an HTTP handler exposing Prometheus 0.0.4 text metrics at /metrics.
// If bearerToken is non-empty, callers must present `Authorization: Bearer <token>`.
func (r *Registry) Handler(bearerToken string) http.HandlerFunc {
	expected := strings.TrimSpace(bearerToken)
	return func(w http.ResponseWriter, req *http.Request) {
		if expected != "" {
			authHdr := req.Header.Get("Authorization")
			got := ""
			if strings.HasPrefix(strings.ToLower(authHdr), "bearer ") {
				got = strings.TrimSpace(authHdr[7:])
			}
			if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="opencube-metrics"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		w.Header().Set("Content-Type", PrometheusContentType)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_ = r.RenderPrometheus(w)
	}
}

// statusCapturingWriter wraps http.ResponseWriter while preserving Flusher and Unwrap()
// so http.NewResponseController (used by SSE streams) continues to work seamlessly.
type statusCapturingWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusCapturingWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCapturingWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusCapturingWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// NormalizeRoute collapses dynamic path segments (cluster IDs, proposal IDs, pods, namespaces, CRDs)
// into bounded route templates so Prometheus label cardinality never explodes.
func NormalizeRoute(pattern, rawPath string) string {
	if p := strings.TrimSpace(pattern); p != "" {
		if idx := strings.IndexByte(p, ' '); idx >= 0 && idx+1 < len(p) {
			return strings.TrimSpace(p[idx+1:])
		}
		return p
	}
	if rawPath == "/metrics" || rawPath == "/" || !strings.HasPrefix(rawPath, "/api/") {
		if strings.HasPrefix(rawPath, "/assets/") {
			return "/assets/*"
		}
		return rawPath
	}
	parts := strings.Split(rawPath, "/")
	// Example: ["", "api", "v1", "clusters", "<id>", "explorer", "pods", "<ns>", "<pod>", "logs"]
	if len(parts) >= 5 && parts[1] == "api" && parts[2] == "v1" {
		switch parts[3] {
		case "clusters":
			if parts[4] != "provision" {
				parts[4] = ":id"
			}
			// /api/v1/clusters/:id/explorer/pods/:ns/:pod/...
			if len(parts) >= 9 && parts[5] == "explorer" && parts[6] == "pods" {
				parts[7] = ":namespace"
				parts[8] = ":pod"
			}
			// /api/v1/clusters/:id/explorer/crds/:crd_name/instances
			if len(parts) >= 8 && parts[5] == "explorer" && parts[6] == "crds" {
				parts[7] = ":crd"
			}
		case "proposals":
			if parts[4] != "cross-cluster" {
				parts[4] = ":id"
			}
		case "incidents", "policies", "runbooks", "sidecars", "tenants", "argo-bindings":
			if parts[4] != "webhook" && parts[4] != "observations" {
				parts[4] = ":id"
			}
		case "agents":
			if parts[4] != "heartbeat" && parts[4] != "tunnel" {
				parts[4] = ":id"
				if len(parts) >= 8 && parts[5] == "tunnel" && parts[6] == "responses" {
					parts[7] = ":req_id"
				}
			}
		}
	}
	for i := 3; i < len(parts); i++ {
		seg := parts[i]
		if seg == "" || strings.HasPrefix(seg, ":") {
			continue
		}
		if looksDynamicSegment(seg) {
			parts[i] = ":id"
		}
	}
	return strings.Join(parts, "/")
}

func looksDynamicSegment(seg string) bool {
	prefixes := []string{"cls-", "prp-", "inc-", "pol-", "sig-", "aud-", "sc-", "rb-", "ten-", "git-", "argo-"}
	for _, p := range prefixes {
		if strings.HasPrefix(seg, p) {
			return true
		}
	}
	// UUID-like segment
	if len(seg) == 36 && strings.Count(seg, "-") == 4 {
		return true
	}
	return false
}

// HTTPMiddleware instruments HTTP request count and duration using bounded normalized routes.
func (r *Registry) HTTPMiddleware(next http.Handler) http.Handler {
	if r == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		start := time.Now()
		sw := &statusCapturingWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, req)

		route := NormalizeRoute("", req.URL.Path)
		statusStr := strconv.Itoa(sw.status)
		r.IncCounter("opencube_http_requests_total", 1, "method", req.Method, "route", route, "status", statusStr)
		// Skip duration histogram for long-lived SSE endpoints so they don't skew latency buckets.
		if !strings.HasSuffix(route, "/stream") && !strings.HasSuffix(route, "/tunnel") && route != "/api/v1/stream/events" {
			r.ObserveHistogram("opencube_http_request_duration_seconds", time.Since(start).Seconds(), "method", req.Method, "route", route)
		}
	})
}
