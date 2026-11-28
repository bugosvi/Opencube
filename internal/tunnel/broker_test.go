package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBrokerConcurrentCallsAndTimeoutCleanup(t *testing.T) {
	b := NewBroker(BrokerOptions{
		MaxInFlightPerCluster: 64,
		SendBufferSize:        32,
		DefaultCallTimeout:    2 * time.Second,
	})

	sess, unreg := b.RegisterSession("cls-a", "agent-a")
	defer unreg()

	if !b.IsConnected("cls-a") || b.ConnectedClusterCount() != 1 {
		t.Fatalf("expected cls-a to be connected")
	}

	// Simulate agent responder goroutine that answers normal calls and drops "hang" ops.
	agentDone := make(chan struct{})
	go func() {
		defer close(agentDone)
		for {
			select {
			case <-sess.Done:
				return
			case req := <-sess.SendCh:
				if req.Op == "hang" {
					continue
				}
				payload, _ := json.Marshal(map[string]string{
					"echo": req.Params["idx"],
					"op":   req.Op,
				})
				_ = b.DeliverResponse("cls-a", Response{
					RequestID:  req.RequestID,
					ClusterID:  "cls-a",
					StatusCode: http.StatusOK,
					Payload:    payload,
				})
			}
		}
	}()

	const workers = 50
	var wg sync.WaitGroup
	var okCount atomic.Int32
	var timeoutCount atomic.Int32

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%5 == 0 {
				ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
				defer cancel()
				_, err := b.Call(ctx, "cls-a", "hang", nil)
				if !errors.Is(err, ErrTunnelTimeout) {
					t.Errorf("worker %d: expected ErrTunnelTimeout, got %v", idx, err)
					return
				}
				timeoutCount.Add(1)
				return
			}
			resp, err := b.Call(context.Background(), "cls-a", OpListNodes, map[string]string{"idx": fmt.Sprintf("%d", idx)})
			if err != nil {
				t.Errorf("worker %d: unexpected Call error: %v", idx, err)
				return
			}
			if resp.StatusCode != http.StatusOK {
				t.Errorf("worker %d: expected 200, got %d", idx, resp.StatusCode)
				return
			}
			var decoded map[string]string
			if err := json.Unmarshal(resp.Payload, &decoded); err != nil || decoded["echo"] != fmt.Sprintf("%d", idx) {
				t.Errorf("worker %d: mismatched payload %s", idx, string(resp.Payload))
				return
			}
			okCount.Add(1)
		}(i)
	}
	wg.Wait()

	if okCount.Load() != 40 || timeoutCount.Load() != 10 {
		t.Fatalf("expected 40 successes and 10 timeouts, got ok=%d timeout=%d", okCount.Load(), timeoutCount.Load())
	}
	if pending := b.PendingCount(); pending != 0 {
		t.Fatalf("expected 0 leaked pending entries, got %d", pending)
	}
	if st := b.Status("cls-a"); st.InFlightCount != 0 || !st.Connected || st.DataSource != DataSourceLiveTunnel {
		t.Fatalf("unexpected tunnel status after completion: %+v", st)
	}

	unreg()
	<-agentDone
	if b.IsConnected("cls-a") || b.ConnectedClusterCount() != 0 {
		t.Fatalf("expected cls-a disconnected after unregister")
	}
	if st := b.Status("cls-a"); st.Connected || st.DataSource != DataSourceGitOpsProjection {
		t.Fatalf("expected gitops-projection status when disconnected, got %+v", st)
	}
}

func TestBrokerSessionSuperseding(t *testing.T) {
	var events []string
	var mu sync.Mutex
	b := NewBroker(BrokerOptions{
		MaxInFlightPerCluster: 8,
		SendBufferSize:        4,
		DefaultCallTimeout:    2 * time.Second,
		OnSessionChange: func(clusterID string, connected bool) {
			mu.Lock()
			events = append(events, fmt.Sprintf("%s:%v", clusterID, connected))
			mu.Unlock()
		},
	})

	sess1, unreg1 := b.RegisterSession("cls-super", "agent-1")

	// Start an in-flight call on sess1 that never receives a response before superseding.
	callErrCh := make(chan error, 1)
	go func() {
		_, err := b.Call(context.Background(), "cls-super", OpListWorkloads, nil)
		callErrCh <- err
	}()

	// Wait until request arrives on sess1 so it's bound to sess1.
	select {
	case <-sess1.SendCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for request on sess1")
	}

	// Register superseding session sess2 BEFORE sess1 calls unreg1.
	sess2, unreg2 := b.RegisterSession("cls-super", "agent-2")
	defer unreg2()

	// sess1.Done must close cleanly.
	select {
	case <-sess1.Done:
	case <-time.After(time.Second):
		t.Fatal("expected sess1.Done to be closed on supersede")
	}

	// In-flight call bound to sess1 must fail with ErrSessionSuperseded.
	select {
	case err := <-callErrCh:
		if !errors.Is(err, ErrSessionSuperseded) {
			t.Fatalf("expected ErrSessionSuperseded, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for superseded call error")
	}

	// Calling old unreg1 MUST NOT unregister sess2!
	unreg1()
	unreg1() // idempotent

	st := b.Status("cls-super")
	if !st.Connected || st.SessionID != sess2.SessionID || st.AgentID != "agent-2" {
		t.Fatalf("expected sess2 to remain active after old unreg1, got %+v", st)
	}

	// Verify sess2 handles calls cleanly.
	go func() {
		req := <-sess2.SendCh
		_ = b.DeliverResponse("cls-super", Response{
			RequestID:  req.RequestID,
			ClusterID:  "cls-super",
			StatusCode: http.StatusOK,
			Payload:    json.RawMessage(`{"ok":true}`),
		})
	}()
	resp, err := b.Call(context.Background(), "cls-super", OpListNodes, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected sess2 call to succeed, got err=%v resp=%+v", err, resp)
	}

	// Verify TouchHeartbeat updates timestamp without race.
	b.TouchHeartbeat("cls-super", sess2.SessionID)

	unreg2()
	if b.IsConnected("cls-super") {
		t.Fatal("expected cls-super disconnected after unreg2")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) < 3 || events[len(events)-1] != "cls-super:false" {
		t.Fatalf("unexpected OnSessionChange sequence: %v", events)
	}
}

func TestBrokerRejectsCrossClusterResponseForgery(t *testing.T) {
	b := NewBroker(BrokerOptions{
		DefaultCallTimeout: 2 * time.Second,
	})

	sessA, unregA := b.RegisterSession("cls-a", "agent-a")
	defer unregA()
	_, unregB := b.RegisterSession("cls-b", "agent-b")
	defer unregB()

	type callResult struct {
		resp *Response
		err  error
	}
	resCh := make(chan callResult, 1)
	go func() {
		r, err := b.Call(context.Background(), "cls-a", OpListNodes, nil)
		resCh <- callResult{resp: r, err: err}
	}()

	var req Request
	select {
	case req = <-sessA.SendCh:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for cls-a request")
	}

	// Forgery 1: cls-b agent tries to deliver response for cls-a's request_id claiming cluster_id=cls-b.
	if err := b.DeliverResponse("cls-b", Response{
		RequestID:  req.RequestID,
		ClusterID:  "cls-b",
		StatusCode: http.StatusOK,
		Payload:    json.RawMessage(`{"forged":true}`),
	}); !errors.Is(err, ErrCrossClusterForgery) {
		t.Fatalf("expected ErrCrossClusterForgery for cross-cluster request_id, got %v", err)
	}

	// Forgery 2: cls-b agent claims cluster_id=cls-a in payload body.
	if err := b.DeliverResponse("cls-b", Response{
		RequestID:  req.RequestID,
		ClusterID:  "cls-a",
		StatusCode: http.StatusOK,
		Payload:    json.RawMessage(`{"forged":true}`),
	}); !errors.Is(err, ErrCrossClusterForgery) {
		t.Fatalf("expected ErrCrossClusterForgery for mismatched payload cluster_id, got %v", err)
	}

	// Legitimate cls-a pending call must STILL be intact and resolvable by cls-a!
	if err := b.DeliverResponse("cls-a", Response{
		RequestID:  req.RequestID,
		ClusterID:  "cls-a",
		StatusCode: http.StatusOK,
		Payload:    json.RawMessage(`{"legit":true}`),
	}); err != nil {
		t.Fatalf("expected legitimate cls-a delivery to succeed after forgery attempts, got %v", err)
	}

	res := <-resCh
	if res.err != nil || string(res.resp.Payload) != `{"legit":true}` {
		t.Fatalf("expected legitimate response, got err=%v payload=%s", res.err, string(res.resp.Payload))
	}

	// Duplicate delivery must return ErrUnknownRequestID.
	if err := b.DeliverResponse("cls-a", Response{
		RequestID:  req.RequestID,
		ClusterID:  "cls-a",
		StatusCode: http.StatusOK,
	}); !errors.Is(err, ErrUnknownRequestID) {
		t.Fatalf("expected ErrUnknownRequestID on replay, got %v", err)
	}
}

func TestBrokerMaxInFlightLimit(t *testing.T) {
	b := NewBroker(BrokerOptions{
		MaxInFlightPerCluster: 2,
		SendBufferSize:        4,
		DefaultCallTimeout:    2 * time.Second,
	})
	sess, unreg := b.RegisterSession("cls-cap", "agent-cap")
	defer unreg()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = b.Call(ctx, "cls-cap", OpListNodes, nil)
		}()
	}

	// Drain the 2 requests so both are guaranteed in-flight.
	for i := 0; i < 2; i++ {
		select {
		case <-sess.SendCh:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for in-flight request")
		}
	}

	// Third concurrent call must fail immediately with ErrTunnelOverloaded.
	if _, err := b.Call(context.Background(), "cls-cap", OpListNodes, nil); !errors.Is(err, ErrTunnelOverloaded) {
		t.Fatalf("expected ErrTunnelOverloaded when at max in-flight, got %v", err)
	}

	cancel()
	wg.Wait()
	if b.PendingCount() != 0 {
		t.Fatalf("expected 0 pending after cancel, got %d", b.PendingCount())
	}
}
