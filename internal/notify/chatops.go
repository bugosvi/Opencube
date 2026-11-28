package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ProviderSlack   = "slack"
	ProviderTeams   = "teams"
	ProviderGeneric = "generic"

	defaultQueueCapacity  = 128
	defaultWorkerCount    = 2
	defaultRequestTimeout = 5 * time.Second
	maxResponseDrainBytes = 64 << 10
)

var (
	ErrNotConfigured  = errors.New("chatops notifications are not configured")
	ErrSSRFBlocked    = errors.New("chatops webhook target blocked by SSRF policy")
	ErrInvalidWebhook = errors.New("invalid chatops webhook URL")
)

type Config struct {
	WebhookURL               string
	Provider                 string // slack | teams | generic
	SigningSecret            string // optional HMAC-SHA256 secret for generic webhooks
	QueueCapacity            int
	Workers                  int
	RequestTimeout           time.Duration
	AllowLoopbackHTTPForTest bool // strictly for Go unit/E2E tests
	OnDelivery               func(provider, outcome string)
}

type Event struct {
	EventType    string            `json:"event_type"`
	Severity     string            `json:"severity,omitempty"`
	Title        string            `json:"title"`
	Summary      string            `json:"summary"`
	TenantID     string            `json:"tenant_id,omitempty"`
	ClusterID    string            `json:"cluster_id,omitempty"`
	ClusterName  string            `json:"cluster_name,omitempty"`
	Namespace    string            `json:"namespace,omitempty"`
	Resource     string            `json:"resource,omitempty"`
	ProposalID   string            `json:"proposal_id,omitempty"`
	IncidentID   string            `json:"incident_id,omitempty"`
	Action       string            `json:"action,omitempty"`
	Effect       string            `json:"effect,omitempty"`
	LinkURL      string            `json:"link_url,omitempty"`
	LinkLabel    string            `json:"link_label,omitempty"`
	Fields       map[string]string `json:"fields,omitempty"`
	TimestampUTC time.Time         `json:"timestamp_utc"`
}

type ConfigStatus struct {
	Enabled       bool   `json:"enabled"`
	Provider      string `json:"provider,omitempty"`
	WebhookHost   string `json:"webhook_host,omitempty"`
	QueueCapacity int    `json:"queue_capacity"`
	SentCount     int64  `json:"sent_count"`
	FailedCount   int64  `json:"failed_count"`
	DroppedCount  int64  `json:"dropped_count"`
}

// Dispatcher asynchronously delivers SSRF-hardened ChatOps notifications to Slack, Teams, or Generic webhooks.
type Dispatcher struct {
	enabled       bool
	provider      string
	webhookURL    string
	webhookHost   string
	signingSecret []byte
	allowLoopback bool
	timeout       time.Duration
	queueCap      int
	client        *http.Client
	onDelivery    func(provider, outcome string)

	queue     chan Event
	closeOnce sync.Once
	mu        sync.RWMutex
	closed    bool
	wg        sync.WaitGroup

	sentCount    atomic.Int64
	failedCount  atomic.Int64
	droppedCount atomic.Int64
}

func NewDispatcher(cfg Config) (*Dispatcher, error) {
	rawURL := strings.TrimSpace(cfg.WebhookURL)
	if rawURL == "" {
		return &Dispatcher{
			enabled:  false,
			queueCap: defaultQueueCapacity,
		}, nil
	}

	prov := strings.ToLower(strings.TrimSpace(cfg.Provider))
	if prov == "" {
		prov = inferProvider(rawURL)
	}
	switch prov {
	case ProviderSlack, ProviderTeams, ProviderGeneric:
	default:
		return nil, fmt.Errorf("unsupported chatops provider %q (expected slack, teams, or generic)", cfg.Provider)
	}

	parsed, err := ValidateWebhookURL(rawURL, cfg.AllowLoopbackHTTPForTest)
	if err != nil {
		return nil, err
	}

	qCap := cfg.QueueCapacity
	if qCap <= 0 {
		qCap = defaultQueueCapacity
	}
	workers := cfg.Workers
	if workers <= 0 {
		workers = defaultWorkerCount
	}
	timeout := cfg.RequestTimeout
	if timeout <= 0 {
		timeout = defaultRequestTimeout
	}

	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
	tr := &http.Transport{
		Proxy: nil, // ignore ambient proxy env to prevent SSRF bypass
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return ssrfSafeDialContext(ctx, dialer, network, addr, cfg.AllowLoopbackHTTPForTest)
		},
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}

	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	d := &Dispatcher{
		enabled:       true,
		provider:      prov,
		webhookURL:    rawURL,
		webhookHost:   fmt.Sprintf("%s://%s", strings.ToLower(parsed.Scheme), parsed.Host),
		signingSecret: []byte(strings.TrimSpace(cfg.SigningSecret)),
		allowLoopback: cfg.AllowLoopbackHTTPForTest,
		timeout:       timeout,
		queueCap:      qCap,
		client:        client,
		onDelivery:    cfg.OnDelivery,
		queue:         make(chan Event, qCap),
	}

	for i := 0; i < workers; i++ {
		d.wg.Add(1)
		go d.worker()
	}
	return d, nil
}

func inferProvider(rawURL string) string {
	lower := strings.ToLower(rawURL)
	switch {
	case strings.Contains(lower, "hooks.slack.com"):
		return ProviderSlack
	case strings.Contains(lower, "webhook.office.com") || strings.Contains(lower, "logic.azure.com"):
		return ProviderTeams
	default:
		return ProviderGeneric
	}
}

// ValidateWebhookURL statically validates the ChatOps webhook URL before connecting.
// Runtime DNS resolution is separately enforced by ssrfSafeDialContext to defeat DNS rebinding.
func ValidateWebhookURL(rawURL string, allowLoopbackHTTP bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, ErrInvalidWebhook
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return nil, fmt.Errorf("%w: contains control characters", ErrInvalidWebhook)
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidWebhook, err)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: embedded userinfo is forbidden", ErrInvalidWebhook)
	}
	host := strings.TrimRight(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return nil, fmt.Errorf("%w: missing host", ErrInvalidWebhook)
	}

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !allowLoopbackHTTP {
			return nil, fmt.Errorf("%w: https scheme is required", ErrSSRFBlocked)
		}
		if host != "localhost" {
			ip := net.ParseIP(host)
			if ip == nil || !ip.IsLoopback() {
				return nil, fmt.Errorf("%w: http is only permitted for loopback in tests", ErrSSRFBlocked)
			}
		}
	default:
		return nil, fmt.Errorf("%w: unsupported scheme %q", ErrSSRFBlocked, u.Scheme)
	}

	if !allowLoopbackHTTP {
		if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
			host == "metadata.google.internal" || host == "metadata.goog" ||
			host == "metadata.azure.internal" || host == "instance-data" {
			return nil, fmt.Errorf("%w: forbidden host %q", ErrSSRFBlocked, host)
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			if isForbiddenIP(ip) {
				return nil, fmt.Errorf("%w: forbidden IP %s", ErrSSRFBlocked, ip.String())
			}
		}
	}
	return u, nil
}

var (
	cgnatPrefix      = netip.MustParsePrefix("100.64.0.0/10")
	thisNetPrefix    = netip.MustParsePrefix("0.0.0.0/8")
	benchmarkPrefix  = netip.MustParsePrefix("198.18.0.0/15")
	reservedV4Prefix = netip.MustParsePrefix("240.0.0.0/4")
	nat64WellKnown   = netip.MustParsePrefix("64:ff9b::/96")
	nat64Local       = netip.MustParsePrefix("64:ff9b:1::/48")
	awsV6Meta        = netip.MustParseAddr("fd00:ec2::254")
	aliMeta          = netip.MustParseAddr("100.100.100.200")
)

func isForbiddenIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return true
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return true
	}
	if cgnatPrefix.Contains(addr) ||
		thisNetPrefix.Contains(addr) ||
		benchmarkPrefix.Contains(addr) ||
		reservedV4Prefix.Contains(addr) ||
		nat64WellKnown.Contains(addr) ||
		nat64Local.Contains(addr) ||
		addr == awsV6Meta ||
		addr == aliMeta {
		return true
	}
	return false
}

func ssrfSafeDialContext(ctx context.Context, dialer *net.Dialer, network, addr string, allowLoopback bool) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: no IP addresses resolved for %q", ErrSSRFBlocked, host)
	}

	var allowed []net.IP
	for _, ipAddr := range ips {
		parsed, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			continue
		}
		parsed = parsed.Unmap()
		if !allowLoopback && isForbiddenIP(parsed) {
			return nil, fmt.Errorf("%w: resolved IP %s for %q is private/loopback/link-local", ErrSSRFBlocked, parsed.String(), host)
		}
		allowed = append(allowed, ipAddr.IP)
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("%w: no permitted IP resolved for %q", ErrSSRFBlocked, host)
	}

	var lastErr error
	for _, ip := range allowed {
		conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	return nil, lastErr
}

func (d *Dispatcher) Enabled() bool {
	return d != nil && d.enabled
}

func (d *Dispatcher) Provider() string {
	if d == nil {
		return ""
	}
	return d.provider
}

func (d *Dispatcher) Status() ConfigStatus {
	if d == nil {
		return ConfigStatus{QueueCapacity: defaultQueueCapacity}
	}
	return ConfigStatus{
		Enabled:       d.enabled,
		Provider:      d.provider,
		WebhookHost:   d.webhookHost,
		QueueCapacity: d.queueCap,
		SentCount:     d.sentCount.Load(),
		FailedCount:   d.failedCount.Load(),
		DroppedCount:  d.droppedCount.Load(),
	}
}

// Enqueue schedules a ChatOps notification asynchronously without blocking the caller.
// Returns false if notifications are disabled, closed, or the bounded queue is full.
func (d *Dispatcher) Enqueue(ev Event) bool {
	if d == nil || !d.enabled {
		return false
	}
	if ev.TimestampUTC.IsZero() {
		ev.TimestampUTC = time.Now().UTC()
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return false
	}
	select {
	case d.queue <- ev:
		return true
	default:
		d.droppedCount.Add(1)
		if d.onDelivery != nil {
			d.onDelivery(d.provider, "dropped")
		}
		return false
	}
}

// SendSync synchronously delivers one ChatOps event (used by POST /api/v1/notifications/test).
func (d *Dispatcher) SendSync(ctx context.Context, ev Event) error {
	if d == nil || !d.enabled {
		return ErrNotConfigured
	}
	if ev.TimestampUTC.IsZero() {
		ev.TimestampUTC = time.Now().UTC()
	}
	return d.deliver(ctx, ev)
}

// Close stops background workers after draining queued events.
func (d *Dispatcher) Close() {
	if d == nil || !d.enabled {
		return
	}
	d.closeOnce.Do(func() {
		d.mu.Lock()
		d.closed = true
		close(d.queue)
		d.mu.Unlock()
		d.wg.Wait()
	})
}

func (d *Dispatcher) worker() {
	defer d.wg.Done()
	for ev := range d.queue {
		ctx, cancel := context.WithTimeout(context.Background(), d.timeout)
		_ = d.deliver(ctx, ev)
		cancel()
	}
}

func (d *Dispatcher) sanitizeDeliveryError(err error) error {
	if err == nil {
		return nil
	}
	var uerr *url.Error
	if errors.As(err, &uerr) {
		redacted := *uerr
		if d.webhookHost != "" {
			redacted.URL = "https://" + d.webhookHost + "/[REDACTED]"
		} else {
			redacted.URL = "[REDACTED]"
		}
		return &redacted
	}
	return err
}

func (d *Dispatcher) deliver(ctx context.Context, ev Event) error {
	body, err := FormatPayload(d.provider, ev)
	if err != nil {
		d.failedCount.Add(1)
		if d.onDelivery != nil {
			d.onDelivery(d.provider, "error")
		}
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.webhookURL, bytes.NewReader(body))
	if err != nil {
		d.failedCount.Add(1)
		if d.onDelivery != nil {
			d.onDelivery(d.provider, "error")
		}
		return d.sanitizeDeliveryError(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "OpenCube-Hub/v0.4.0")
	if d.provider == ProviderGeneric && len(d.signingSecret) > 0 {
		mac := hmac.New(sha256.New, d.signingSecret)
		_, _ = mac.Write(body)
		req.Header.Set("X-OpenCube-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	resp, err := d.client.Do(req)
	if err != nil {
		d.failedCount.Add(1)
		if d.onDelivery != nil {
			d.onDelivery(d.provider, "error")
		}
		return d.sanitizeDeliveryError(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseDrainBytes))

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		d.failedCount.Add(1)
		if d.onDelivery != nil {
			d.onDelivery(d.provider, "error")
		}
		return fmt.Errorf("%w: webhook redirected with HTTP %d", ErrSSRFBlocked, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		d.failedCount.Add(1)
		if d.onDelivery != nil {
			d.onDelivery(d.provider, "error")
		}
		return fmt.Errorf("chatops webhook returned HTTP %d", resp.StatusCode)
	}

	d.sentCount.Add(1)
	if d.onDelivery != nil {
		d.onDelivery(d.provider, "ok")
	}
	return nil
}

// FormatPayload renders an Event into Slack Block Kit, Microsoft Teams Adaptive Card v1.4,
// or Generic OpenCube webhook JSON.
func FormatPayload(provider string, ev Event) ([]byte, error) {
	if ev.TimestampUTC.IsZero() {
		ev.TimestampUTC = time.Now().UTC()
	}
	title := strings.TrimSpace(ev.Title)
	if title == "" {
		title = fmt.Sprintf("OpenCube Event: %s", ev.EventType)
	}

	switch strings.ToLower(strings.TrimSpace(provider)) {
	case ProviderSlack:
		return formatSlackBlockKit(title, ev)
	case ProviderTeams:
		return formatTeamsAdaptiveCard(title, ev)
	default:
		return json.Marshal(ev)
	}
}

func formatSlackBlockKit(title string, ev Event) ([]byte, error) {
	headerText := title
	if len(headerText) > 150 {
		headerText = headerText[:147] + "..."
	}
	fields := []map[string]any{}
	addField := func(label, val string) {
		if strings.TrimSpace(val) == "" {
			return
		}
		fields = append(fields, map[string]any{
			"type": "mrkdwn",
			"text": fmt.Sprintf("*%s:*\n%s", label, val),
		})
	}
	addField("Event", ev.EventType)
	addField("Severity", ev.Severity)
	addField("Cluster", firstStr(ev.ClusterName, ev.ClusterID))
	addField("Target", joinNSRes(ev.Namespace, ev.Resource))
	addField("Action", ev.Action)
	addField("Effect", ev.Effect)
	addField("Tenant", ev.TenantID)

	blocks := []map[string]any{
		{
			"type": "header",
			"text": map[string]any{
				"type":  "plain_text",
				"text":  headerText,
				"emoji": true,
			},
		},
	}
	if strings.TrimSpace(ev.Summary) != "" {
		blocks = append(blocks, map[string]any{
			"type": "section",
			"text": map[string]any{
				"type": "mrkdwn",
				"text": ev.Summary,
			},
		})
	}
	if len(fields) > 0 {
		blocks = append(blocks, map[string]any{
			"type":   "section",
			"fields": fields,
		})
	}
	if strings.TrimSpace(ev.LinkURL) != "" {
		btnText := strings.TrimSpace(ev.LinkLabel)
		if btnText == "" {
			btnText = "Open in GitOps / Hub"
		}
		blocks = append(blocks, map[string]any{
			"type": "actions",
			"elements": []map[string]any{{
				"type": "button",
				"text": map[string]any{
					"type": "plain_text",
					"text": btnText,
				},
				"url": ev.LinkURL,
			}},
		})
	}
	blocks = append(blocks, map[string]any{
		"type": "context",
		"elements": []map[string]any{{
			"type": "mrkdwn",
			"text": fmt.Sprintf("OpenCube Hub · %s", ev.TimestampUTC.UTC().Format(time.RFC3339)),
		}},
	})

	payload := map[string]any{
		"text":   title,
		"blocks": blocks,
	}
	return json.Marshal(payload)
}

func formatTeamsAdaptiveCard(title string, ev Event) ([]byte, error) {
	facts := []map[string]string{}
	addFact := func(k, v string) {
		if strings.TrimSpace(v) == "" {
			return
		}
		facts = append(facts, map[string]string{"title": k, "value": v})
	}
	addFact("Event", ev.EventType)
	addFact("Severity", ev.Severity)
	addFact("Cluster", firstStr(ev.ClusterName, ev.ClusterID))
	addFact("Workload", joinNSRes(ev.Namespace, ev.Resource))
	addFact("Action", ev.Action)
	addFact("Effect", ev.Effect)
	addFact("Proposal", ev.ProposalID)
	addFact("Timestamp", ev.TimestampUTC.UTC().Format(time.RFC3339))

	body := []map[string]any{
		{
			"type":   "TextBlock",
			"size":   "Medium",
			"weight": "Bolder",
			"text":   title,
			"wrap":   true,
		},
	}
	if strings.TrimSpace(ev.Summary) != "" {
		body = append(body, map[string]any{
			"type": "TextBlock",
			"text": ev.Summary,
			"wrap": true,
		})
	}
	if len(facts) > 0 {
		body = append(body, map[string]any{
			"type":  "FactSet",
			"facts": facts,
		})
	}

	card := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
		"type":    "AdaptiveCard",
		"version": "1.4",
		"body":    body,
	}
	if strings.TrimSpace(ev.LinkURL) != "" {
		btnLabel := strings.TrimSpace(ev.LinkLabel)
		if btnLabel == "" {
			btnLabel = "View Details"
		}
		card["actions"] = []map[string]any{{
			"type":  "Action.OpenUrl",
			"title": btnLabel,
			"url":   ev.LinkURL,
		}}
	}

	envelope := map[string]any{
		"type": "message",
		"attachments": []map[string]any{{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"contentUrl":  nil,
			"content":     card,
		}},
	}
	return json.Marshal(envelope)
}

func firstStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func joinNSRes(ns, res string) string {
	ns = strings.TrimSpace(ns)
	res = strings.TrimSpace(res)
	if ns != "" && res != "" {
		return ns + "/" + res
	}
	return firstStr(ns, res)
}
