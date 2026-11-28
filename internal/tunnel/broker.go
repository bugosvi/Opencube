package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

const (
	OpListNodes        = "list_nodes"
	OpListNamespaces   = "list_namespaces"
	OpListWorkloads    = "list_workloads"
	OpListServices     = "list_services"
	OpListEvents       = "list_events"
	OpListCRDs         = "list_crds"
	OpListCRDInstances = "list_crd_instances"
	OpPodLogs          = "pod_logs"
	OpPodExec          = "pod_exec"

	DataSourceLiveTunnel       = "live-tunnel"
	DataSourceGitOpsProjection = "gitops-projection"

	defaultMaxInFlightPerCluster = 64
	defaultSendBufferSize        = 32
	defaultCallTimeout           = 10 * time.Second
	defaultHeartbeatInterval     = 20 * time.Second
)

var (
	ErrTunnelDisconnected  = errors.New("agent reverse tunnel is not connected")
	ErrTunnelOverloaded    = errors.New("agent reverse tunnel max in-flight limit reached")
	ErrTunnelTimeout       = errors.New("agent reverse tunnel request timed out")
	ErrSessionSuperseded   = errors.New("agent reverse tunnel session superseded by newer connection")
	ErrCrossClusterForgery = errors.New("tunnel response cluster_id does not match pending request or agent scope")
	ErrUnknownRequestID    = errors.New("unknown or expired tunnel request_id")
)

type Request struct {
	RequestID   string            `json:"request_id"`
	ClusterID   string            `json:"cluster_id"`
	Op          string            `json:"op"`
	Params      map[string]string `json:"params,omitempty"`
	DeadlineUTC time.Time         `json:"deadline_utc"`
}

type Response struct {
	RequestID   string          `json:"request_id"`
	ClusterID   string          `json:"cluster_id"`
	StatusCode  int             `json:"status_code"`
	Payload     json.RawMessage `json:"payload,omitempty"`
	Error       string          `json:"error,omitempty"`
	CompletedAt time.Time       `json:"completed_at"`
}

type Status struct {
	ClusterID       string     `json:"cluster_id"`
	Connected       bool       `json:"connected"`
	SessionID       string     `json:"session_id,omitempty"`
	AgentID         string     `json:"agent_id,omitempty"`
	ConnectedAt     *time.Time `json:"connected_at,omitempty"`
	LastHeartbeatAt *time.Time `json:"last_heartbeat_at,omitempty"`
	InFlightCount   int        `json:"in_flight_count"`
	DataSource      string     `json:"data_source"`
}

// Type aliases matching both short and qualified names across packages.
type (
	TunnelRequest  = Request
	TunnelResponse = Response
	TunnelStatus   = Status
)

type BrokerOptions struct {
	MaxInFlightPerCluster int
	SendBufferSize        int
	DefaultCallTimeout    time.Duration
	HeartbeatInterval     time.Duration
	OnSessionChange       func(clusterID string, connected bool)
}

type Session struct {
	SessionID string
	ClusterID string
	AgentID   string
	SendCh    <-chan Request
	Done      <-chan struct{}

	sendCh          chan Request
	done            chan struct{}
	closeOnce       sync.Once
	connectedAt     time.Time
	lastHeartbeatAt time.Time
	inFlight        int
	superseded      bool
}

func (s *Session) closeDone() {
	s.closeOnce.Do(func() {
		close(s.done)
	})
}

type pendingCall struct {
	requestID       string
	targetClusterID string
	sessionID       string
	respCh          chan Response
}

type Broker struct {
	opts     BrokerOptions
	mu       sync.RWMutex
	sessions map[string]*Session
	pending  map[string]*pendingCall
}

func NewBroker(opts BrokerOptions) *Broker {
	if opts.MaxInFlightPerCluster <= 0 {
		opts.MaxInFlightPerCluster = defaultMaxInFlightPerCluster
	}
	if opts.SendBufferSize <= 0 {
		opts.SendBufferSize = defaultSendBufferSize
	}
	if opts.DefaultCallTimeout <= 0 {
		opts.DefaultCallTimeout = defaultCallTimeout
	}
	if opts.HeartbeatInterval <= 0 {
		opts.HeartbeatInterval = defaultHeartbeatInterval
	}
	return &Broker{
		opts:     opts,
		sessions: make(map[string]*Session),
		pending:  make(map[string]*pendingCall),
	}
}

func (b *Broker) HeartbeatInterval() time.Duration {
	return b.opts.HeartbeatInterval
}

// RegisterSession attaches an outbound agent tunnel stream for clusterID.
// Any previously active session for the same clusterID is superseded cleanly by closing its Done channel
// (never closing SendCh so concurrent Call senders never panic).
func (b *Broker) RegisterSession(clusterID, agentID string) (*Session, func()) {
	clusterID = strings.TrimSpace(clusterID)
	agentID = strings.TrimSpace(agentID)
	now := time.Now().UTC()

	sendCh := make(chan Request, b.opts.SendBufferSize)
	doneCh := make(chan struct{})
	sess := &Session{
		SessionID:       "tsess-" + uuid.NewString(),
		ClusterID:       clusterID,
		AgentID:         agentID,
		SendCh:          sendCh,
		Done:            doneCh,
		sendCh:          sendCh,
		done:            doneCh,
		connectedAt:     now,
		lastHeartbeatAt: now,
	}

	b.mu.Lock()
	old := b.sessions[clusterID]
	b.sessions[clusterID] = sess
	if old != nil {
		old.superseded = true
		for reqID, pc := range b.pending {
			if pc.sessionID == old.SessionID {
				delete(b.pending, reqID)
			}
		}
		old.closeDone()
	}
	onChange := b.opts.OnSessionChange
	b.mu.Unlock()

	if onChange != nil {
		onChange(clusterID, true)
	}

	var unregOnce sync.Once
	unregister := func() {
		unregOnce.Do(func() {
			b.mu.Lock()
			sess.closeDone()
			wasCurrent := false
			if cur, ok := b.sessions[clusterID]; ok && cur.SessionID == sess.SessionID {
				delete(b.sessions, clusterID)
				wasCurrent = true
			}
			for reqID, pc := range b.pending {
				if pc.sessionID == sess.SessionID {
					delete(b.pending, reqID)
				}
			}
			cb := b.opts.OnSessionChange
			b.mu.Unlock()

			if wasCurrent && cb != nil {
				cb(clusterID, false)
			}
		})
	}

	return sess, unregister
}

func (b *Broker) TouchHeartbeat(clusterID, sessionID string) {
	now := time.Now().UTC()
	b.mu.Lock()
	if cur, ok := b.sessions[clusterID]; ok && cur.SessionID == sessionID {
		cur.lastHeartbeatAt = now
	}
	b.mu.Unlock()
}

func (b *Broker) IsConnected(clusterID string) bool {
	b.mu.RLock()
	_, ok := b.sessions[clusterID]
	b.mu.RUnlock()
	return ok
}

func (b *Broker) ConnectedClusterCount() int {
	b.mu.RLock()
	n := len(b.sessions)
	b.mu.RUnlock()
	return n
}

func (b *Broker) PendingCount() int {
	b.mu.RLock()
	n := len(b.pending)
	b.mu.RUnlock()
	return n
}

func (b *Broker) Status(clusterID string) Status {
	b.mu.RLock()
	sess, ok := b.sessions[clusterID]
	if !ok || sess == nil {
		b.mu.RUnlock()
		return Status{
			ClusterID:  clusterID,
			Connected:  false,
			DataSource: DataSourceGitOpsProjection,
		}
	}
	connAt := sess.connectedAt
	hbAt := sess.lastHeartbeatAt
	st := Status{
		ClusterID:       clusterID,
		Connected:       true,
		SessionID:       sess.SessionID,
		AgentID:         sess.AgentID,
		ConnectedAt:     &connAt,
		LastHeartbeatAt: &hbAt,
		InFlightCount:   sess.inFlight,
		DataSource:      DataSourceLiveTunnel,
	}
	b.mu.RUnlock()
	return st
}

// Call dispatches a request to the connected cluster agent and waits for its correlated response,
// session termination, or context deadline.
func (b *Broker) Call(ctx context.Context, clusterID, op string, params map[string]string) (*Response, error) {
	clusterID = strings.TrimSpace(clusterID)
	op = strings.TrimSpace(op)
	if clusterID == "" {
		return nil, ErrTunnelDisconnected
	}

	callCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		callCtx, cancel = context.WithTimeout(ctx, b.opts.DefaultCallTimeout)
		defer cancel()
	}
	deadline, _ := callCtx.Deadline()

	var clonedParams map[string]string
	if len(params) > 0 {
		clonedParams = make(map[string]string, len(params))
		for k, v := range params {
			clonedParams[k] = v
		}
	}

	reqID := "treq-" + uuid.NewString()
	req := Request{
		RequestID:   reqID,
		ClusterID:   clusterID,
		Op:          op,
		Params:      clonedParams,
		DeadlineUTC: deadline.UTC(),
	}
	pc := &pendingCall{
		requestID:       reqID,
		targetClusterID: clusterID,
		respCh:          make(chan Response, 1),
	}

	b.mu.Lock()
	sess := b.sessions[clusterID]
	if sess == nil {
		b.mu.Unlock()
		return nil, ErrTunnelDisconnected
	}
	if sess.inFlight >= b.opts.MaxInFlightPerCluster {
		b.mu.Unlock()
		return nil, ErrTunnelOverloaded
	}
	pc.sessionID = sess.SessionID
	sess.inFlight++
	b.pending[reqID] = pc
	b.mu.Unlock()

	defer func() {
		b.mu.Lock()
		delete(b.pending, reqID)
		if sess.inFlight > 0 {
			sess.inFlight--
		}
		b.mu.Unlock()
	}()

	// Enqueue request onto session send queue without ever risking send on closed channel.
	select {
	case sess.sendCh <- req:
	case <-sess.done:
		return nil, b.sessionClosedError(sess)
	case <-callCtx.Done():
		return nil, b.contextDoneError(ctx, callCtx)
	}

	// Wait for correlated response or cancellation.
	select {
	case resp := <-pc.respCh:
		return &resp, nil
	case <-sess.done:
		// Check if response arrived simultaneously with session close.
		select {
		case resp := <-pc.respCh:
			return &resp, nil
		default:
		}
		return nil, b.sessionClosedError(sess)
	case <-callCtx.Done():
		select {
		case resp := <-pc.respCh:
			return &resp, nil
		default:
		}
		return nil, b.contextDoneError(ctx, callCtx)
	}
}

func (b *Broker) sessionClosedError(sess *Session) error {
	b.mu.RLock()
	superseded := sess.superseded
	b.mu.RUnlock()
	if superseded {
		return ErrSessionSuperseded
	}
	return ErrTunnelDisconnected
}

func (b *Broker) contextDoneError(parentCtx, callCtx context.Context) error {
	if errors.Is(parentCtx.Err(), context.Canceled) {
		return parentCtx.Err()
	}
	if errors.Is(callCtx.Err(), context.DeadlineExceeded) {
		return ErrTunnelTimeout
	}
	return callCtx.Err()
}

// DeliverResponse resolves a pending Call after verifying strict cluster-scope ownership.
// If authenticatedClusterID does not match resp.ClusterID or the pending request's targetClusterID,
// ErrCrossClusterForgery is returned and the legitimate pending call remains untouched.
func (b *Broker) DeliverResponse(authenticatedClusterID string, resp Response) error {
	authCluster := strings.TrimSpace(authenticatedClusterID)
	respCluster := strings.TrimSpace(resp.ClusterID)
	reqID := strings.TrimSpace(resp.RequestID)

	if authCluster == "" {
		return ErrCrossClusterForgery
	}
	if respCluster != "" && respCluster != authCluster {
		return ErrCrossClusterForgery
	}
	resp.ClusterID = authCluster
	if reqID == "" {
		return ErrUnknownRequestID
	}

	b.mu.Lock()
	pc, ok := b.pending[reqID]
	if !ok {
		b.mu.Unlock()
		return ErrUnknownRequestID
	}
	if pc.targetClusterID != authCluster {
		b.mu.Unlock()
		return ErrCrossClusterForgery
	}
	delete(b.pending, reqID)
	b.mu.Unlock()

	if resp.CompletedAt.IsZero() {
		resp.CompletedAt = time.Now().UTC()
	}

	select {
	case pc.respCh <- resp:
	default:
	}
	return nil
}
