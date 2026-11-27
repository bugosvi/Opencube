package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/bugosvi/Opencube/internal/agent"
	"github.com/bugosvi/Opencube/internal/hub"
)

func main() {
	hubURL := flag.String("hub-url", envOr("OPENCUBE_HUB_URL", "http://127.0.0.1:8080"), "OpenCube Hub URL")
	clusterID := flag.String("cluster-id", os.Getenv("OPENCUBE_CLUSTER_ID"), "Registered cluster ID")
	agentToken := flag.String("agent-token", os.Getenv("OPENCUBE_AGENT_TOKEN"), "Scoped cluster agent bearer token")
	kubeAPIURL := flag.String("kube-api-url", os.Getenv("OPENCUBE_KUBE_API_URL"), "Optional Kubernetes API server URL")
	promURL := flag.String("prometheus-url", os.Getenv("OPENCUBE_PROMETHEUS_URL"), "Optional Prometheus server URL")
	monURL := flag.String("monitoring-url", os.Getenv("OPENCUBE_MONITORING_URL"), "Optional Grafana/monitoring deep-link URL")
	interval := flag.Duration("interval", 15*time.Second, "Observation & heartbeat poll interval")
	insecureSkipTLS := flag.Bool("insecure-skip-tls-verify", envOr("OPENCUBE_INSECURE_SKIP_TLS_VERIFY", "false") == "true", "Skip TLS certificate verification (unsafe; dev/testing only)")
	once := flag.Bool("once", false, "Run one observation & heartbeat cycle and exit")
	flag.Parse()

	if *clusterID == "" || *agentToken == "" {
		log.Fatalf("--cluster-id and --agent-token (or OPENCUBE_CLUSTER_ID / OPENCUBE_AGENT_TOKEN) are required")
	}

	rt := agent.NewRuntime(agent.Config{
		HubURL:                *hubURL,
		ClusterID:             *clusterID,
		AgentToken:            *agentToken,
		Version:               hub.Version,
		KubeAPIURL:            *kubeAPIURL,
		PrometheusURL:         *promURL,
		MonitoringURL:         *monURL,
		PollInterval:          *interval,
		InsecureSkipTLSVerify: *insecureSkipTLS,
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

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
