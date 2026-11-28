package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestChatOpsSSRFProtectionBlocksPrivateAndLoopback(t *testing.T) {
	blocked := []string{
		"http://hooks.slack.com/services/T/B/X",
		"https://127.0.0.1/hook",
		"https://localhost/hook",
		"https://169.254.169.254/latest/meta-data/",
		"https://10.0.0.1/webhook",
		"https://172.16.0.5/webhook",
		"https://192.168.1.10/webhook",
		"https://[::1]/webhook",
		"https://metadata.google.internal/computeMetadata/v1/",
		"https://user:pass@hooks.slack.com/services/T/B/X",
	}
	for _, raw := range blocked {
		if _, err := NewDispatcher(Config{WebhookURL: raw, Provider: ProviderGeneric}); err == nil {
			t.Errorf("expected SSRF protection to block %q", raw)
		}
	}

	// Valid public HTTPS URL should initialize cleanly without connecting.
	d, err := NewDispatcher(Config{
		WebhookURL: "https://hooks.slack.com/services/T000/B000/SECRET_TOKEN_DO_NOT_LEAK",
		Provider:   ProviderSlack,
	})
	if err != nil {
		t.Fatalf("expected valid Slack HTTPS webhook to succeed: %v", err)
	}
	defer d.Close()

	st := d.Status()
	if !st.Enabled || st.Provider != ProviderSlack || st.WebhookHost != "https://hooks.slack.com" {
		t.Fatalf("unexpected status: %+v", st)
	}
	if strings.Contains(st.WebhookHost, "SECRET_TOKEN") {
		t.Fatalf("webhook token path leaked in WebhookHost: %q", st.WebhookHost)
	}
}

func TestChatOpsFormatsAndHMACAndRedirectBlock(t *testing.T) {
	var mu sync.Mutex
	var gotBodies [][]byte
	var gotSigs []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/ok", http.StatusFound)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotBodies = append(gotBodies, raw)
		gotSigs = append(gotSigs, r.Header.Get("X-OpenCube-Signature-256"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ev := Event{
		EventType:   "proposal.auto_rolled_back",
		Severity:    "critical",
		Title:       "Auto-Rollback Triggered on checkout-api",
		Summary:     "Recurring OOMKilled during soak window; reverted merge commit abc1234",
		TenantID:    "payments",
		ClusterName: "prod-eu-1",
		Namespace:   "checkout",
		Resource:    "Deployment/checkout-api",
		ProposalID:  "prp-12345678",
		Action:      "rightsize-memory",
		Effect:      "auto-git",
		LinkURL:     "https://github.com/org/repo/pull/42",
		LinkLabel:   "Inspect PR #42",
	}

	// 1. Slack Block Kit
	slackDisp, err := NewDispatcher(Config{
		WebhookURL:               srv.URL + "/slack",
		Provider:                 ProviderSlack,
		AllowLoopbackHTTPForTest: true,
	})
	if err != nil {
		t.Fatalf("slack NewDispatcher: %v", err)
	}
	defer slackDisp.Close()
	if err := slackDisp.SendSync(context.Background(), ev); err != nil {
		t.Fatalf("slack SendSync: %v", err)
	}

	// 2. Teams Adaptive Card v1.4
	teamsDisp, err := NewDispatcher(Config{
		WebhookURL:               srv.URL + "/teams",
		Provider:                 ProviderTeams,
		AllowLoopbackHTTPForTest: true,
	})
	if err != nil {
		t.Fatalf("teams NewDispatcher: %v", err)
	}
	defer teamsDisp.Close()
	if err := teamsDisp.SendSync(context.Background(), ev); err != nil {
		t.Fatalf("teams SendSync: %v", err)
	}

	// 3. Generic HMAC-SHA256 signed webhook
	const secret = "chatops-hmac-signing-secret"
	genDisp, err := NewDispatcher(Config{
		WebhookURL:               srv.URL + "/generic",
		Provider:                 ProviderGeneric,
		SigningSecret:            secret,
		AllowLoopbackHTTPForTest: true,
	})
	if err != nil {
		t.Fatalf("generic NewDispatcher: %v", err)
	}
	defer genDisp.Close()
	if err := genDisp.SendSync(context.Background(), ev); err != nil {
		t.Fatalf("generic SendSync: %v", err)
	}

	// 4. Redirect MUST be blocked!
	redirDisp, err := NewDispatcher(Config{
		WebhookURL:               srv.URL + "/redirect",
		Provider:                 ProviderGeneric,
		AllowLoopbackHTTPForTest: true,
	})
	if err != nil {
		t.Fatalf("redirect NewDispatcher: %v", err)
	}
	defer redirDisp.Close()
	if err := redirDisp.SendSync(context.Background(), ev); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected redirect to fail with ErrSSRFBlocked, got %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(gotBodies) != 3 {
		t.Fatalf("expected 3 delivered webhooks, got %d", len(gotBodies))
	}

	var slackPayload map[string]any
	if err := json.Unmarshal(gotBodies[0], &slackPayload); err != nil {
		t.Fatalf("unmarshal slack payload: %v", err)
	}
	if _, ok := slackPayload["blocks"].([]any); !ok {
		t.Fatalf("expected Slack Block Kit blocks array, got %s", string(gotBodies[0]))
	}

	var teamsPayload map[string]any
	if err := json.Unmarshal(gotBodies[1], &teamsPayload); err != nil {
		t.Fatalf("unmarshal teams payload: %v", err)
	}
	if teamsPayload["type"] != "message" || !strings.Contains(string(gotBodies[1]), "AdaptiveCard") || !strings.Contains(string(gotBodies[1]), "FactSet") {
		t.Fatalf("expected Teams Adaptive Card v1.4 payload, got %s", string(gotBodies[1]))
	}

	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(gotBodies[2])
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSigs[2] != wantSig {
		t.Fatalf("generic HMAC mismatch: got %q, want %q", gotSigs[2], wantSig)
	}
}

func TestChatOpsQueueSaturationIsNonBlocking(t *testing.T) {
	blockCh := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-blockCh
		w.WriteHeader(http.StatusOK)
	}))
	defer func() {
		close(blockCh)
		srv.Close()
	}()

	d, err := NewDispatcher(Config{
		WebhookURL:               srv.URL,
		Provider:                 ProviderGeneric,
		QueueCapacity:            2,
		Workers:                  1,
		RequestTimeout:           2 * time.Second,
		AllowLoopbackHTTPForTest: true,
	})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}
	defer d.Close()

	dropped := 0
	for i := 0; i < 20; i++ {
		if !d.Enqueue(Event{EventType: "incident.created", Title: "burst"}) {
			dropped++
		}
	}
	if dropped == 0 || d.Status().DroppedCount == 0 {
		t.Fatalf("expected bounded queue to drop excess events without blocking; dropped=%d status=%+v", dropped, d.Status())
	}
}

func TestChatOpsConcurrentEnqueueAndCloseAndErrorRedaction(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	secretURL := srv.URL + "/services/T000/B000/SUPERSECRETTOKEN123"

	d, err := NewDispatcher(Config{
		WebhookURL:               secretURL,
		Provider:                 ProviderSlack,
		QueueCapacity:            16,
		Workers:                  2,
		RequestTimeout:           time.Second,
		AllowLoopbackHTTPForTest: true,
	})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}

	// Race Enqueue concurrently against Close() — must never panic on closed channel.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				d.Enqueue(Event{EventType: "proposal.created", Title: "race test"})
			}
		}()
	}
	d.Close()
	wg.Wait()

	// Shut down server to trigger transport *url.Error and verify secret webhook path is redacted.
	srv.Close()
	sendErr := d.SendSync(context.Background(), Event{EventType: "notification.test", Title: "err redact"})
	if sendErr == nil {
		t.Fatalf("expected transport error against closed server")
	}
	if strings.Contains(sendErr.Error(), "SUPERSECRETTOKEN123") {
		t.Fatalf("transport error leaked secret webhook path: %v", sendErr)
	}
}
