package hub

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bugosvi/Opencube/internal/auth"
	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/bugosvi/Opencube/internal/explorer"
	"github.com/bugosvi/Opencube/internal/tunnel"
	"github.com/google/uuid"
)

const (
	eventSubBufferSize       = 64
	sseKeepaliveInterval     = 20 * time.Second
	logStreamPollInterval    = 1500 * time.Millisecond
	logStreamDedupRingSize   = 2048
	maxLogStreamsPerCluster  = 8
	maxLogStreamsPerActor    = 4
)

// StreamEvent represents a tenant-scoped control-plane SSE event.
type StreamEvent struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	TenantID  string    `json:"tenant_id"`
	ClusterID string    `json:"cluster_id,omitempty"`
	Timestamp time.Time `json:"timestamp"`
	Payload   any       `json:"payload,omitempty"`
}

type eventSubscriber struct {
	id            string
	tenantID      string // empty allowed ONLY when isAdmin == true (all tenants)
	isAdmin       bool
	clusterFilter string
	ch            chan StreamEvent
}

// EventBroker fans out control-plane lifecycle events to tenant-isolated SSE subscribers
// and bounds concurrent live pod log streams per cluster and per user.
type EventBroker struct {
	mu                sync.RWMutex
	subs              map[string]*eventSubscriber
	clusterLogStreams map[string]int
	actorLogStreams   map[string]int
}

func NewEventBroker() *EventBroker {
	return &EventBroker{
		subs:              make(map[string]*eventSubscriber),
		clusterLogStreams: make(map[string]int),
		actorLogStreams:   make(map[string]int),
	}
}

// AcquireLogStream reserves a concurrent SSE pod-log stream slot for (clusterID, actorID).
// Returns (releaseFn, true) on success, or (nil, false) when per-cluster or per-actor limits are reached.
func (eb *EventBroker) AcquireLogStream(clusterID, actorID string) (func(), bool) {
	if eb == nil {
		return func() {}, true
	}
	eb.mu.Lock()
	defer eb.mu.Unlock()
	if eb.clusterLogStreams == nil {
		eb.clusterLogStreams = make(map[string]int)
	}
	if eb.actorLogStreams == nil {
		eb.actorLogStreams = make(map[string]int)
	}
	if eb.clusterLogStreams[clusterID] >= maxLogStreamsPerCluster || (actorID != "" && eb.actorLogStreams[actorID] >= maxLogStreamsPerActor) {
		return nil, false
	}
	eb.clusterLogStreams[clusterID]++
	if actorID != "" {
		eb.actorLogStreams[actorID]++
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			eb.mu.Lock()
			defer eb.mu.Unlock()
			if eb.clusterLogStreams[clusterID] <= 1 {
				delete(eb.clusterLogStreams, clusterID)
			} else {
				eb.clusterLogStreams[clusterID]--
			}
			if actorID != "" {
				if eb.actorLogStreams[actorID] <= 1 {
					delete(eb.actorLogStreams, actorID)
				} else {
					eb.actorLogStreams[actorID]--
				}
			}
		})
	}, true
}

func (eb *EventBroker) Subscribe(tenantID string, isAdmin bool, clusterFilter string) (<-chan StreamEvent, func()) {
	sub := &eventSubscriber{
		id:            "sub-" + uuid.NewString(),
		tenantID:      strings.TrimSpace(tenantID),
		isAdmin:       isAdmin,
		clusterFilter: strings.TrimSpace(clusterFilter),
		ch:            make(chan StreamEvent, eventSubBufferSize),
	}
	eb.mu.Lock()
	eb.subs[sub.id] = sub
	eb.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			eb.mu.Lock()
			delete(eb.subs, sub.id)
			eb.mu.Unlock()
		})
	}
	return sub.ch, unsub
}

func (eb *EventBroker) SubscriberCount() int {
	eb.mu.RLock()
	n := len(eb.subs)
	eb.mu.RUnlock()
	return n
}

func (eb *EventBroker) Publish(ev StreamEvent) {
	if eb == nil {
		return
	}
	if strings.TrimSpace(ev.ID) == "" {
		ev.ID = "ev-" + uuid.NewString()
	}
	if strings.TrimSpace(ev.TenantID) == "" {
		ev.TenantID = domain.DefaultTenantID
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}

	eb.mu.RLock()
	targets := make([]*eventSubscriber, 0, len(eb.subs))
	for _, sub := range eb.subs {
		if !sub.matches(ev) {
			continue
		}
		targets = append(targets, sub)
	}
	eb.mu.RUnlock()

	for _, sub := range targets {
		select {
		case sub.ch <- ev:
		default:
			// Slow consumer: drop event rather than blocking Hub request handling.
		}
	}
}

func (sub *eventSubscriber) matches(ev StreamEvent) bool {
	if sub.isAdmin {
		if sub.tenantID != "" && sub.tenantID != ev.TenantID {
			return false
		}
	} else {
		if sub.tenantID == "" || sub.tenantID != ev.TenantID {
			return false
		}
	}
	if sub.clusterFilter != "" && sub.clusterFilter != ev.ClusterID {
		return false
	}
	return true
}

func (s *Server) publishEvent(eventType, tenantID, clusterID string, payload any) {
	if s.events == nil {
		return
	}
	s.events.Publish(StreamEvent{
		Type:      eventType,
		TenantID:  firstNonEmpty(tenantID, domain.DefaultTenantID),
		ClusterID: strings.TrimSpace(clusterID),
		Payload:   payload,
	})
}

var forbiddenQueryTokenKeys = map[string]bool{
	"token":         true,
	"access_token":  true,
	"jwt":           true,
	"bearer":        true,
	"authorization": true,
	"auth_token":    true,
}

// rejectQueryToken enforces zero bearer tokens in URL query strings on SSE endpoints.
func (s *Server) rejectQueryToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k := range r.URL.Query() {
			if forbiddenQueryTokenKeys[strings.ToLower(strings.TrimSpace(k))] {
				writeError(w, http.StatusBadRequest, "bearer tokens in URL query parameters are forbidden; pass Authorization: Bearer header instead")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleStreamEvents(w http.ResponseWriter, r *http.Request) {
	princ, ok := auth.PrincipalFromContext(r.Context())
	if !ok || princ == nil {
		writeError(w, http.StatusUnauthorized, "missing principal")
		return
	}
	if princ.Role == auth.RoleAgent {
		writeError(w, http.StatusForbidden, "cluster agents are not permitted on human event streams")
		return
	}

	tenantScope, errStatus, errMsg := s.resolveTenantScope(princ, r)
	if errStatus != 0 {
		writeError(w, errStatus, errMsg)
		return
	}
	clusterFilter, cStatus, cErr := s.resolveClusterFilterForPrincipal(r.Context(), princ, r.URL.Query().Get("cluster_id"))
	if cStatus != 0 {
		writeError(w, cStatus, cErr)
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported by response writer")
		return
	}

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	setSSEHeaders(w)
	w.WriteHeader(http.StatusOK)

	ch, unsub := s.events.Subscribe(tenantScope, princ.Role == auth.RoleAdmin, clusterFilter)
	defer unsub()

	readyPayload, _ := json.Marshal(map[string]any{
		"tenant_id":  tenantScope,
		"cluster_id": clusterFilter,
		"connected":  true,
	})
	if err := writeSSEFrame(w, flusher, rc, fmt.Sprintf("event: ready\ndata: %s\n\n", string(readyPayload))); err != nil {
		return
	}

	ticker := time.NewTicker(sseKeepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev := <-ch:
			raw, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			frame := fmt.Sprintf("id: %s\nevent: %s\ndata: %s\n\n", ev.ID, ev.Type, string(raw))
			if err := writeSSEFrame(w, flusher, rc, frame); err != nil {
				return
			}
		case <-ticker.C:
			if err := writeSSEFrame(w, flusher, rc, ": keepalive\n\n"); err != nil {
				return
			}
		}
	}
}

type logDedupRing struct {
	order []string
	set   map[string]struct{}
	cap   int
}

func newLogDedupRing(capacity int) *logDedupRing {
	return &logDedupRing{
		order: make([]string, 0, capacity),
		set:   make(map[string]struct{}, capacity),
		cap:   capacity,
	}
}

func (r *logDedupRing) addIfNew(line explorer.PodLogLine) bool {
	h := sha256.Sum256([]byte(line.Timestamp + "\x00" + line.Stream + "\x00" + line.Message))
	key := hex.EncodeToString(h[:12])
	if _, exists := r.set[key]; exists {
		return false
	}
	if len(r.order) >= r.cap {
		oldest := r.order[0]
		r.order = r.order[1:]
		delete(r.set, oldest)
	}
	r.order = append(r.order, key)
	r.set[key] = struct{}{}
	return true
}

func (s *Server) handleStreamPodLogs(w http.ResponseWriter, r *http.Request) {
	_, cls, ok := s.loadClusterForExplorer(w, r)
	if !ok {
		return
	}

	q := r.URL.Query()
	ns := strings.TrimSpace(r.PathValue("namespace"))
	pod := strings.TrimSpace(r.PathValue("pod"))
	container := strings.TrimSpace(q.Get("container"))
	if err := explorer.ValidatePodTarget(ns, pod, container); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	tail := explorer.DefaultLogTail
	tailWasSet := false
	if rawTail := strings.TrimSpace(q.Get("tail")); rawTail != "" {
		parsed, err := strconv.Atoi(rawTail)
		if err != nil {
			writeError(w, http.StatusBadRequest, "tail query parameter must be an integer")
			return
		}
		tail = parsed
		tailWasSet = true
	}
	clampedTail := explorer.ClampTail(tail, tailWasSet)

	timestamps := true
	if rawTS := strings.TrimSpace(q.Get("timestamps")); rawTS != "" {
		switch strings.ToLower(rawTS) {
		case "1", "true", "yes":
			timestamps = true
		case "0", "false", "no":
			timestamps = false
		default:
			writeError(w, http.StatusBadRequest, "timestamps query parameter must be a boolean")
			return
		}
	}
	search := q.Get("search")
	onceMode := q.Get("once") == "1" || strings.EqualFold(q.Get("once"), "true")

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported by response writer")
		return
	}

	princ, _ := auth.PrincipalFromContext(r.Context())
	actorID := ""
	if princ != nil {
		actorID = princ.ActorID
	}
	releaseStream, allowed := s.events.AcquireLogStream(cls.ID, actorID)
	if !allowed {
		writeError(w, http.StatusTooManyRequests, "too many concurrent pod log streams for this cluster or user")
		return
	}
	defer releaseStream()

	useLive := s.shouldUseLiveTunnel(r, cls.ID)
	dataSource := tunnel.DataSourceGitOpsProjection
	if useLive {
		dataSource = tunnel.DataSourceLiveTunnel
	}

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	setSSEHeaders(w)
	w.Header().Set("X-OpenCube-Data-Source", dataSource)
	w.WriteHeader(http.StatusOK)

	emitLine := func(line explorer.PodLogLine) error {
		raw, err := json.Marshal(line)
		if err != nil {
			return nil
		}
		return writeSSEFrame(w, flusher, rc, fmt.Sprintf("event: log\ndata: %s\n\n", string(raw)))
	}
	emitNotice := func(source, msg string) error {
		raw, _ := json.Marshal(map[string]string{
			"source":  source,
			"message": msg,
		})
		return writeSSEFrame(w, flusher, rc, fmt.Sprintf("event: notice\ndata: %s\n\n", string(raw)))
	}

	if !useLive {
		data, err := s.assembleClusterExplorerData(r.Context(), cls, true)
		if err != nil {
			_ = emitNotice(tunnel.DataSourceGitOpsProjection, "failed to load projection logs: "+err.Error())
			return
		}
		res, err := explorer.BuildPodLogs(data, explorer.PodLogOptions{
			Namespace:  ns,
			Pod:        pod,
			Container:  container,
			Tail:       clampedTail,
			TailWasSet: true,
			Search:     search,
			Timestamps: timestamps,
		})
		if err != nil {
			_ = emitNotice(tunnel.DataSourceGitOpsProjection, err.Error())
			return
		}
		for _, line := range res.Lines {
			if err := emitLine(line); err != nil {
				return
			}
		}
		if err := emitNotice(tunnel.DataSourceGitOpsProjection, "agent reverse tunnel is offline; showing GitOps projection snapshot"); err != nil {
			return
		}
		if onceMode {
			return
		}
		ticker := time.NewTicker(sseKeepaliveInterval)
		defer ticker.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
				if err := writeSSEFrame(w, flusher, rc, ": keepalive\n\n"); err != nil {
					return
				}
			}
		}
	}

	ring := newLogDedupRing(logStreamDedupRingSize)
	fetchAndEmit := func(sinceSeconds int) bool {
		// Always request timestamps=true from the agent so repeated identical log messages
		// at distinct instants are not falsely collapsed by logDedupRing when timestamps=false.
		params := map[string]string{
			"namespace":  ns,
			"pod":        pod,
			"container":  container,
			"tail":       strconv.Itoa(clampedTail),
			"search":     search,
			"timestamps": "true",
		}
		if sinceSeconds > 0 {
			params["since_seconds"] = strconv.Itoa(sinceSeconds)
		}
		var logsRes explorer.PodLogsResponse
		okTunnel, _, _ := s.callTunnelJSON(r.Context(), cls.ID, tunnel.OpPodLogs, params, &logsRes)
		if !okTunnel {
			return false
		}
		for _, line := range logsRes.Lines {
			if !ring.addIfNew(line) {
				continue
			}
			if !timestamps {
				line.Timestamp = ""
			}
			if err := emitLine(line); err != nil {
				return false
			}
		}
		return true
	}

	if !fetchAndEmit(0) {
		_ = emitNotice(tunnel.DataSourceGitOpsProjection, "live tunnel disconnected while reading pod logs")
		return
	}
	if onceMode {
		return
	}

	pollTicker := time.NewTicker(logStreamPollInterval)
	defer pollTicker.Stop()
	hbTicker := time.NewTicker(sseKeepaliveInterval)
	defer hbTicker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-pollTicker.C:
			if !s.tunnel.IsConnected(cls.ID) {
				_ = emitNotice(tunnel.DataSourceGitOpsProjection, "agent reverse tunnel disconnected")
				return
			}
			if !fetchAndEmit(5) {
				if r.Context().Err() != nil {
					return
				}
				_ = emitNotice(tunnel.DataSourceGitOpsProjection, "live tunnel log poll interrupted")
				return
			}
		case <-hbTicker.C:
			if err := writeSSEFrame(w, flusher, rc, ": keepalive\n\n"); err != nil {
				return
			}
		}
	}
}
