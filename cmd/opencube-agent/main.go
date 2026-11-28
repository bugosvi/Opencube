package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/bugosvi/Opencube/internal/agent"
	"github.com/bugosvi/Opencube/internal/hub"
)

func main() {
	hubURL := flag.String("hub-url", envOr("OPENCUBE_HUB_URL", "http://127.0.0.1:8080"), "OpenCube Hub URL")
	clusterID := flag.String("cluster-id", os.Getenv("OPENCUBE_CLUSTER_ID"), "Registered cluster ID")
	agentToken := flag.String("agent-token", os.Getenv("OPENCUBE_AGENT_TOKEN"), "Scoped cluster agent bearer token")
	spiffeSVIDFile := flag.String("spiffe-svid-file", os.Getenv("OPENCUBE_SPIFFE_SVID_FILE"), "Path to rotated SPIFFE JWT-SVID token file (alternative to --agent-token)")
	spiffeSocket := flag.String("spiffe-endpoint-socket", os.Getenv("SPIFFE_ENDPOINT_SOCKET"), "SPIFFE Workload API Unix socket path (alternative to --agent-token)")
	spiffeAudience := flag.String("spiffe-audience", envOr("OPENCUBE_SPIFFE_AUDIENCE", "opencube-hub"), "Target audience when requesting SPIFFE JWT-SVIDs")
	healthAddr := flag.String("health-addr", os.Getenv("OPENCUBE_HEALTH_ADDR"), "Optional HTTP listen address for /healthz probes (e.g. :8081)")
	kubeAPIURL := flag.String("kube-api-url", os.Getenv("OPENCUBE_KUBE_API_URL"), "Optional Kubernetes API server URL")
	promURL := flag.String("prometheus-url", os.Getenv("OPENCUBE_PROMETHEUS_URL"), "Optional Prometheus server URL")
	monURL := flag.String("monitoring-url", os.Getenv("OPENCUBE_MONITORING_URL"), "Optional Grafana/monitoring deep-link URL")
	interval := flag.Duration("interval", 15*time.Second, "Observation & heartbeat poll interval")
	enableTunnel := flag.Bool("enable-tunnel", envOr("OPENCUBE_ENABLE_TUNNEL", "true") == "true", "Enable outbound HTTP/SSE reverse control tunnel to Hub (default true when not --once)")
	tunnelMaxBackoff := flag.Duration("tunnel-max-backoff", 30*time.Second, "Maximum reconnect backoff duration for outbound reverse control tunnel")
	insecureSkipTLS := flag.Bool("insecure-skip-tls-verify", envOr("OPENCUBE_INSECURE_SKIP_TLS_VERIFY", "false") == "true", "Skip TLS certificate verification (unsafe; dev/testing only)")
	once := flag.Bool("once", false, "Run one observation & heartbeat cycle and exit")
	flag.Parse()

	hasAuth := strings.TrimSpace(*agentToken) != "" ||
		strings.TrimSpace(*spiffeSVIDFile) != "" ||
		strings.TrimSpace(*spiffeSocket) != ""
	if strings.TrimSpace(*clusterID) == "" || !hasAuth {
		log.Fatalf("--cluster-id and one of --agent-token, --spiffe-svid-file, or --spiffe-endpoint-socket (SPIFFE_ENDPOINT_SOCKET) are required")
	}

	rt := agent.NewRuntime(agent.Config{
		HubURL:                *hubURL,
		ClusterID:             *clusterID,
		AgentToken:            *agentToken,
		SPIFFESVIDFile:        *spiffeSVIDFile,
		SPIFFEEndpointSocket:  *spiffeSocket,
		SPIFFEAudience:        *spiffeAudience,
		Version:               hub.Version,
		KubeAPIURL:            *kubeAPIURL,
		PrometheusURL:         *promURL,
		MonitoringURL:         *monURL,
		PollInterval:          *interval,
		DisableTunnel:         !*enableTunnel || *once,
		TunnelMaxBackoff:      *tunnelMaxBackoff,
		InsecureSkipTLSVerify: *insecureSkipTLS,
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if addr := strings.TrimSpace(*healthAddr); addr != "" && !*once {
		hmux := http.NewServeMux()
		hmux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
		})
		hsrv := &http.Server{
			Addr:              addr,
			Handler:           hmux,
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			if err := hsrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("opencube-agent: health server error: %v", err)
			}
		}()
		go func() {
			<-ctx.Done()
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = hsrv.Shutdown(shutCtx)
		}()
	}

	if *once {
		if err := rt.RunOnce(ctx); err != nil {
			log.Fatalf("agent cycle failed: %v", err)
		}
		log.Printf("opencube-agent completed observation & heartbeat cycle for %s", *clusterID)
		return
	}

	log.Printf("opencube-agent %s started for cluster %s -> %s", hub.Version, *clusterID, *hubURL)
	if err := rt.Run(ctx); err != nil {
		log.Fatalf("agent exited with error: %v", err)
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
