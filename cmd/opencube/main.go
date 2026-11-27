package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

type cliConfig struct {
	HubURL string `json:"hub_url"`
	Token  string `json:"token"`
	Actor  string `json:"actor,omitempty"`
}

var (
	flagHubURL string
	flagToken  string
	flagJSON   bool
)

func main() {
	root := &cobra.Command{
		Use:   "opencube",
		Short: "OpenCube CLI — unified multi-cluster control plane & safe agentic GitOps",
		SilenceUsage: true,
	}
	root.PersistentFlags().StringVar(&flagHubURL, "hub-url", "", "OpenCube Hub URL (overrides saved config)")
	root.PersistentFlags().StringVar(&flagToken, "token", "", "Bearer token (overrides saved config)")
	root.PersistentFlags().BoolVar(&flagJSON, "json", false, "Output raw JSON for scripts and automation")

	root.AddCommand(
		newLoginCmd(),
		newStatusCmd(),
		newClusterCmd(),
		newPolicyCmd(),
		newAgentCmd(),
		newSignalCmd(),
		newIncidentCmd(),
		newProposalCmd(),
		newAuditCmd(),
	)

	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}

func configFilePath() (string, error) {
	if custom := os.Getenv("OPENCUBE_CONFIG"); custom != "" {
		return custom, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config directory: %w", err)
	}
	return filepath.Join(dir, "opencube", "config.json"), nil
}

func loadConfig() cliConfig {
	var cfg cliConfig
	if p, err := configFilePath(); err == nil {
		if raw, err := os.ReadFile(p); err == nil {
			_ = json.Unmarshal(raw, &cfg)
		}
	}
	if v := os.Getenv("OPENCUBE_HUB_URL"); v != "" {
		cfg.HubURL = v
	}
	if v := os.Getenv("OPENCUBE_TOKEN"); v != "" {
		cfg.Token = v
	}
	if flagHubURL != "" {
		cfg.HubURL = flagHubURL
	}
	if flagToken != "" {
		cfg.Token = flagToken
	}
	if cfg.HubURL == "" {
		cfg.HubURL = "http://127.0.0.1:8080"
	}
	return cfg
}

func saveConfig(cfg cliConfig) error {
	p, err := configFilePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, raw, 0o600)
}

func apiCall(method, apiPath string, reqBody any, respOut any) error {
	cfg := loadConfig()
	var body io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	fullURL := strings.TrimRight(cfg.HubURL, "/") + apiPath
	req, err := http.NewRequest(method, fullURL, body)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("request %s %s failed: %w", method, fullURL, err)
	}
	defer resp.Body.Close()
	rawResp, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errObj map[string]string
		if json.Unmarshal(rawResp, &errObj) == nil && errObj["error"] != "" {
			return fmt.Errorf("API %d: %s", resp.StatusCode, errObj["error"])
		}
		return fmt.Errorf("API %d: %s", resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}
	if respOut != nil {
		return json.Unmarshal(rawResp, respOut)
	}
	return nil
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func newLoginCmd() *cobra.Command {
	var email, name, role string
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Authenticate with OpenCube Hub and save session credentials",
		RunE: func(_ *cobra.Command, _ []string) error {
			cfg := loadConfig()
			directToken := flagToken
			if directToken == "" {
				directToken = os.Getenv("OPENCUBE_TOKEN")
			}
			if directToken != "" {
				// BYO corporate OIDC token passed via --token or OPENCUBE_TOKEN
				var me map[string]any
				if err := apiCall(http.MethodGet, "/api/v1/auth/me", nil, &me); err != nil {
					return err
				}
				actor, _ := me["actor_id"].(string)
				if err := saveConfig(cliConfig{HubURL: cfg.HubURL, Token: directToken, Actor: actor}); err != nil {
					return err
				}
				if flagJSON {
					return printJSON(me)
				}
				fmt.Printf("Authenticated to %s as %s\n", cfg.HubURL, actor)
				return nil
			}
			var res struct {
				Token   string `json:"token"`
				ActorID string `json:"actor_id"`
				Name    string `json:"name"`
				Role    string `json:"role"`
			}
			if err := apiCall(http.MethodPost, "/api/v1/auth/login", map[string]any{
				"email": email,
				"name":  name,
				"role":  role,
			}, &res); err != nil {
				return err
			}
			if err := saveConfig(cliConfig{HubURL: cfg.HubURL, Token: res.Token, Actor: res.ActorID}); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(res)
			}
			fmt.Printf("Logged in to %s as %s (role=%s)\n", cfg.HubURL, res.ActorID, res.Role)
			return nil
		},
	}
	cmd.Flags().StringVar(&email, "email", "sre@opencube.local", "Operator email")
	cmd.Flags().StringVar(&name, "name", "Platform SRE", "Operator display name")
	cmd.Flags().StringVar(&role, "role", "admin", "Role (admin, operator, viewer)")
	return cmd
}

func newStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show OpenCube Hub multi-cluster overview",
		RunE: func(_ *cobra.Command, _ []string) error {
			var ov domain.HubOverview
			if err := apiCall(http.MethodGet, "/api/v1/overview", nil, &ov); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(ov)
			}
			fmt.Printf("OpenCube Hub %s (mode: %s)\n", ov.Version, ov.HubMode)
			fmt.Printf("Clusters: %d (Healthy Agents: %d, Argo Synced: %d)\n", ov.TotalClusters, ov.HealthyAgents, ov.SyncedClusters)
			fmt.Printf("Incidents: %d open | Proposals: %d pending, %d synced, %d denied\n", ov.OpenIncidents, ov.PendingProposals, ov.SyncedProposals, ov.DeniedProposals)
			fmt.Printf("Guardrail Policies: %d | Immutable Audit Events: %d\n", ov.ActivePolicies, ov.TotalAuditEvents)
			return nil
		},
	}
}

func newClusterCmd() *cobra.Command {
	clusterCmd := &cobra.Command{
		Use:   "cluster",
		Short: "Manage imported Kubernetes clusters",
	}

	var distro, env, apiServer, gitProvider, gitTopology, repoURL, baseBranch, manifestRoot, argoMode, argoURL, argoApp, monURL, promURL string
	importCmd := &cobra.Command{
		Use:   "import <name>",
		Short: "Import an existing Kubernetes cluster with GitOps + Guardrails",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var resp map[string]any
			err := apiCall(http.MethodPost, "/api/v1/clusters", map[string]any{
				"name":             args[0],
				"distribution":     distro,
				"environment":      env,
				"api_server_url":   apiServer,
				"git_provider":     gitProvider,
				"git_topology":     gitTopology,
				"repo_url":         repoURL,
				"base_branch":      baseBranch,
				"manifest_root":    manifestRoot,
				"argo_mode":        argoMode,
				"argo_server_url":  argoURL,
				"argo_application": argoApp,
				"monitoring_url":   monURL,
				"prometheus_url":   promURL,
			}, &resp)
			if err != nil {
				return err
			}
			if flagJSON {
				return printJSON(resp)
			}
			clsMap, _ := resp["cluster"].(map[string]any)
			polMap, _ := resp["default_policy"].(map[string]any)
			fmt.Printf("Imported cluster %s (%s)\n", clsMap["name"], clsMap["id"])
			fmt.Printf("Default Guardrail attached: %s (effect=%s)\n", polMap["name"], polMap["effect"])
			fmt.Printf("Run 'opencube cluster agent-manifest %s' to deploy the least-privilege cluster agent.\n", clsMap["id"])
			return nil
		},
	}
	importCmd.Flags().StringVar(&distro, "distro", "eks", "Kubernetes distribution (eks, aks, gke, openshift, rke2, vanilla)")
	importCmd.Flags().StringVar(&env, "env", "production", "Environment (production, staging, dev)")
	importCmd.Flags().StringVar(&apiServer, "api-server", "", "Kubernetes API server URL")
	importCmd.Flags().StringVar(&gitProvider, "git-provider", "local", "Git provider (github, gitlab, local)")
	importCmd.Flags().StringVar(&gitTopology, "git-topology", "repo-per-cluster", "Git topology (repo-per-cluster, mono-repo, hub-of-hubs)")
	importCmd.Flags().StringVar(&repoURL, "repo-url", "", "GitOps repository URL")
	importCmd.Flags().StringVar(&baseBranch, "base-branch", "main", "Target GitOps base branch")
	importCmd.Flags().StringVar(&manifestRoot, "manifest-root", "workloads", "Manifest directory inside Git repo")
	importCmd.Flags().StringVar(&argoMode, "argo-mode", "byo", "Argo CD mode (byo or hub-managed)")
	importCmd.Flags().StringVar(&argoURL, "argo-url", "", "Existing Argo CD server URL")
	importCmd.Flags().StringVar(&argoApp, "argo-app", "", "Argo CD Application name")
	importCmd.Flags().StringVar(&monURL, "monitoring-url", "", "Grafana/Datadog workload dashboard URL")
	importCmd.Flags().StringVar(&promURL, "prometheus-url", "", "Prometheus API URL")

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List registered clusters",
		RunE: func(_ *cobra.Command, _ []string) error {
			var list []domain.Cluster
			if err := apiCall(http.MethodGet, "/api/v1/clusters", nil, &list); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(list)
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tNAME\tDISTRO\tENV\tAGENT\tGIT TOPOLOGY\tARGO SYNC")
			for _, c := range list {
				agentSt := c.Status
				if c.AgentStatus != nil {
					agentSt = c.AgentStatus.Status
				}
				topo := "-"
				if c.GitBinding != nil {
					topo = string(c.GitBinding.Topology)
				}
				argoSt := "-"
				if c.ArgoBinding != nil {
					argoSt = fmt.Sprintf("%s/%s", c.ArgoBinding.SyncStatus, c.ArgoBinding.HealthStatus)
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", c.ID, c.Name, c.Distribution, c.Environment, agentSt, topo, argoSt)
			}
			return tw.Flush()
		},
	}

	getCmd := &cobra.Command{
		Use:   "get <id-or-name>",
		Short: "Inspect a cluster and its bindings",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var cls domain.Cluster
			if err := apiCall(http.MethodGet, "/api/v1/clusters/"+url.PathEscape(args[0]), nil, &cls); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(cls)
			}
			fmt.Printf("Cluster:      %s (%s)\n", cls.Name, cls.ID)
			fmt.Printf("Distribution: %s | Environment: %s | Status: %s\n", cls.Distribution, cls.Environment, cls.Status)
			if cls.AgentStatus != nil {
				fmt.Printf("Agent:        %s (status=%s, k8s=%s, nodes=%d)\n", cls.AgentStatus.AgentID, cls.AgentStatus.Status, cls.AgentStatus.K8sVersion, cls.AgentStatus.NodeCount)
			}
			if cls.GitBinding != nil {
				fmt.Printf("Git Binding:  %s (%s) %s@%s (root=%s)\n", cls.GitBinding.Provider, cls.GitBinding.Topology, cls.GitBinding.RepoURL, cls.GitBinding.BaseBranch, cls.GitBinding.ManifestRoot)
			}
			if cls.ArgoBinding != nil {
				fmt.Printf("Argo CD:      %s app=%s (%s/%s)\n", cls.ArgoBinding.Mode, cls.ArgoBinding.ApplicationName, cls.ArgoBinding.SyncStatus, cls.ArgoBinding.HealthStatus)
			}
			return nil
		},
	}

	deleteCmd := &cobra.Command{
		Use:   "delete <id-or-name>",
		Short: "Remove a cluster from the Hub registry",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var res map[string]any
			if err := apiCall(http.MethodDelete, "/api/v1/clusters/"+url.PathEscape(args[0]), nil, &res); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(res)
			}
			fmt.Printf("Deleted cluster %v\n", res["deleted"])
			return nil
		},
	}

	manifestCmd := &cobra.Command{
		Use:   "agent-manifest <id-or-name>",
		Short: "Render least-privilege Kubernetes manifest for the cluster agent",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var res struct {
				ClusterID  string `json:"cluster_id"`
				AgentToken string `json:"agent_token"`
				Manifest   string `json:"manifest"`
			}
			if err := apiCall(http.MethodGet, "/api/v1/clusters/"+url.PathEscape(args[0])+"/agent-manifest", nil, &res); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(res)
			}
			fmt.Print(res.Manifest)
			return nil
		},
	}

	clusterCmd.AddCommand(importCmd, listCmd, getCmd, deleteCmd, manifestCmd)
	return clusterCmd
}

func newPolicyCmd() *cobra.Command {
	polCmd := &cobra.Command{
		Use:   "policy",
		Short: "Manage Guardrail autonomy policies",
	}

	var file string
	applyCmd := &cobra.Command{
		Use:   "apply -f <policy.yaml>",
		Short: "Apply a GuardrailPolicy YAML/JSON file (V1 allows deny and propose)",
		RunE: func(_ *cobra.Command, _ []string) error {
			raw, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			dec := yaml.NewDecoder(bytes.NewReader(raw))
			var applied []domain.GuardrailPolicy
			for {
				var node yaml.Node
				err := dec.Decode(&node)
				if err == io.EOF {
					break
				}
				if err != nil {
					return fmt.Errorf("parse policy file: %w", err)
				}
				if node.Kind == 0 {
					continue
				}
				var pol domain.GuardrailPolicy
				var crd struct {
					Kind     string `yaml:"kind" json:"kind"`
					Metadata struct {
						Name      string `yaml:"name" json:"name"`
						Namespace string `yaml:"namespace" json:"namespace"`
					} `yaml:"metadata" json:"metadata"`
					Spec *domain.GuardrailPolicy `yaml:"spec" json:"spec"`
				}
				if err := node.Decode(&crd); err == nil && (crd.Kind == "GuardrailPolicy" || crd.Spec != nil) {
					if crd.Spec == nil {
						return fmt.Errorf("GuardrailPolicy CRD document %q is missing spec", crd.Metadata.Name)
					}
					pol = *crd.Spec
					if pol.Name == "" {
						pol.Name = crd.Metadata.Name
					}
					if pol.Scope == domain.PolicyScopeNamespace && pol.Namespace == "" && crd.Metadata.Namespace != "" {
						pol.Namespace = crd.Metadata.Namespace
					}
				} else if err := node.Decode(&pol); err != nil {
					return fmt.Errorf("decode policy document: %w", err)
				}

				var saved domain.GuardrailPolicy
				if err := apiCall(http.MethodPost, "/api/v1/policies", pol, &saved); err != nil {
					return err
				}
				applied = append(applied, saved)
				if !flagJSON {
					fmt.Printf("Applied GuardrailPolicy %s (%s) scope=%s effect=%s priority=%d\n", saved.Name, saved.ID, saved.Scope, saved.Effect, saved.Priority)
				}
			}
			if flagJSON {
				return printJSON(applied)
			}
			return nil
		},
	}
	applyCmd.Flags().StringVarP(&file, "file", "f", "", "Path to GuardrailPolicy YAML or JSON file")
	_ = applyCmd.MarkFlagRequired("file")

	var clusterID string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List active GuardrailPolicies",
		RunE: func(_ *cobra.Command, _ []string) error {
			path := "/api/v1/policies"
			if clusterID != "" {
				path += "?cluster_id=" + url.QueryEscape(clusterID)
			}
			var list []domain.GuardrailPolicy
			if err := apiCall(http.MethodGet, path, nil, &list); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(list)
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tNAME\tSCOPE\tCLUSTER\tEFFECT\tPRIORITY\tREVIEWERS")
			for _, p := range list {
				cls := p.ClusterID
				if cls == "" {
					cls = "*"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%d\n", p.ID, p.Name, p.Scope, cls, p.Effect, p.Priority, p.Constraints.RequiredReviewers)
			}
			return tw.Flush()
		},
	}
	listCmd.Flags().StringVar(&clusterID, "cluster-id", "", "Filter policies applicable to cluster")

	getCmd := &cobra.Command{
		Use:   "get <id-or-name>",
		Short: "Get a GuardrailPolicy",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var p domain.GuardrailPolicy
			if err := apiCall(http.MethodGet, "/api/v1/policies/"+url.PathEscape(args[0]), nil, &p); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(p)
			}
			fmt.Printf("Policy:      %s (%s)\n", p.Name, p.ID)
			if p.Description != "" {
				fmt.Printf("Description: %s\n", p.Description)
			}
			fmt.Printf("Scope:       %s | Cluster: %s | Namespace: %s\n", p.Scope, valueOrDash(p.ClusterID), valueOrDash(p.Namespace))
			fmt.Printf("Effect:      %s | Priority: %d\n", p.Effect, p.Priority)
			fmt.Printf("Constraints: max_replica_delta=%d max_namespaces=%d required_reviewers=%d\n",
				p.Constraints.MaxReplicaDelta, p.Constraints.MaxNamespaces, p.Constraints.RequiredReviewers)
			if p.Constraints.AllowedStartUTC != "" && p.Constraints.AllowedEndUTC != "" {
				fmt.Printf("Window UTC:  %s - %s\n", p.Constraints.AllowedStartUTC, p.Constraints.AllowedEndUTC)
			}
			return nil
		},
	}

	deleteCmd := &cobra.Command{
		Use:   "delete <id-or-name>",
		Short: "Delete a GuardrailPolicy",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var res map[string]any
			if err := apiCall(http.MethodDelete, "/api/v1/policies/"+url.PathEscape(args[0]), nil, &res); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(res)
			}
			fmt.Printf("Deleted policy %v\n", res["deleted"])
			return nil
		},
	}

	polCmd.AddCommand(applyCmd, listCmd, getCmd, deleteCmd)
	return polCmd
}

func valueOrDash(v string) string {
	if v == "" {
		return "-"
	}
	return v
}

func newAgentCmd() *cobra.Command {
	agCmd := &cobra.Command{
		Use:   "agent",
		Short: "Inspect cluster agent health and heartbeats",
	}
	statusCmd := &cobra.Command{
		Use:     "status",
		Aliases: []string{"list"},
		Short:   "List cluster agent statuses",
		RunE: func(_ *cobra.Command, _ []string) error {
			var list []domain.AgentStatus
			if err := apiCall(http.MethodGet, "/api/v1/agents", nil, &list); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(list)
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "CLUSTER\tAGENT ID\tSTATUS\tK8S VERSION\tNODES\tLAST HEARTBEAT")
			for _, a := range list {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\n", a.ClusterID, a.AgentID, a.Status, a.K8sVersion, a.NodeCount, a.LastHeartbeatAt.Format(time.RFC3339))
			}
			return tw.Flush()
		},
	}
	agCmd.AddCommand(statusCmd)
	return agCmd
}

func newSignalCmd() *cobra.Command {
	sigCmd := &cobra.Command{
		Use:   "signal",
		Short: "Emit or list workload signals",
	}
	var clusterID, sigType, severity, ns, kind, resource, message string
	emitCmd := &cobra.Command{
		Use:   "emit",
		Short: "Emit a signal into the OpenCube Signal Bus",
		RunE: func(_ *cobra.Command, _ []string) error {
			var res map[string]any
			if err := apiCall(http.MethodPost, "/api/v1/signals", map[string]any{
				"cluster_id":    clusterID,
				"type":          sigType,
				"severity":      severity,
				"namespace":     ns,
				"kind":          kind,
				"resource_name": resource,
				"message":       message,
			}, &res); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(res)
			}
			prop, _ := res["proposal"].(map[string]any)
			if prop != nil {
				fmt.Printf("Signal processed -> Proposal %s: status=%s effect=%s pr=%v\n", prop["id"], prop["status"], prop["effect"], prop["pr_url"])
			} else {
				fmt.Println("Signal recorded (no remediation rule matched).")
			}
			return nil
		},
	}
	emitCmd.Flags().StringVar(&clusterID, "cluster-id", "", "Cluster ID or name")
	emitCmd.Flags().StringVar(&sigType, "type", "OOMKilled", "Signal type (OOMKilled, CrashLoopBackOff, HighSaturation, ProbeUnhealthy)")
	emitCmd.Flags().StringVar(&severity, "severity", "high", "Severity (low, medium, high, critical)")
	emitCmd.Flags().StringVar(&ns, "namespace", "payments", "Workload namespace")
	emitCmd.Flags().StringVar(&kind, "kind", "Deployment", "Workload kind")
	emitCmd.Flags().StringVar(&resource, "resource", "", "Workload name")
	emitCmd.Flags().StringVar(&message, "message", "Container terminated with exit code 137 (OOMKilled)", "Signal summary")
	_ = emitCmd.MarkFlagRequired("cluster-id")
	_ = emitCmd.MarkFlagRequired("resource")

	sigCmd.AddCommand(emitCmd)
	return sigCmd
}

func newIncidentCmd() *cobra.Command {
	incCmd := &cobra.Command{
		Use:   "incident",
		Short: "Inspect correlated workload incidents",
	}
	var clusterID string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List incidents",
		RunE: func(_ *cobra.Command, _ []string) error {
			path := "/api/v1/incidents"
			if clusterID != "" {
				path += "?cluster_id=" + url.QueryEscape(clusterID)
			}
			var list []domain.Incident
			if err := apiCall(http.MethodGet, path, nil, &list); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(list)
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tCLUSTER\tWORKLOAD\tSIGNAL\tSEVERITY\tSTATUS\tPROPOSAL")
			for _, inc := range list {
				fmt.Fprintf(tw, "%s\t%s\t%s/%s\t%s\t%s\t%s\t%s\n", inc.ID, inc.ClusterID, inc.Namespace, inc.ResourceName, inc.SignalType, inc.Severity, inc.Status, inc.ProposalID)
			}
			return tw.Flush()
		},
	}
	listCmd.Flags().StringVar(&clusterID, "cluster-id", "", "Filter by cluster")
	incCmd.AddCommand(listCmd)
	return incCmd
}

func newProposalCmd() *cobra.Command {
	propCmd := &cobra.Command{
		Use:   "proposal",
		Short: "Review, approve, or reject GitOps remediation proposals",
	}

	var clusterID, status string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List proposals",
		RunE: func(_ *cobra.Command, _ []string) error {
			vals := url.Values{}
			if clusterID != "" {
				vals.Set("cluster_id", clusterID)
			}
			if status != "" {
				vals.Set("status", status)
			}
			path := "/api/v1/proposals"
			if enc := vals.Encode(); enc != "" {
				path += "?" + enc
			}
			var list []domain.Proposal
			if err := apiCall(http.MethodGet, path, nil, &list); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(list)
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tCLUSTER\tWORKLOAD\tACTION\tEFFECT\tSTATUS\tAPPROVALS\tPR")
			for _, p := range list {
				pr := p.PRURL
				if pr == "" {
					pr = "-"
				}
				req := p.RequiredReviewers
				if req < 1 {
					req = 1
				}
				approvals := fmt.Sprintf("%d/%d", len(p.Approvals), req)
				fmt.Fprintf(tw, "%s\t%s\t%s/%s\t%s\t%s\t%s\t%s\t%s\n", p.ID, p.ClusterID, p.Namespace, p.ResourceName, p.Action, p.Effect, p.Status, approvals, pr)
			}
			return tw.Flush()
		},
	}
	listCmd.Flags().StringVar(&clusterID, "cluster-id", "", "Filter by cluster ID")
	listCmd.Flags().StringVar(&status, "status", "", "Filter by status (proposed, denied, approved, synced, rejected)")

	showCmd := &cobra.Command{
		Use:   "show <proposal-id>",
		Short: "Show proposal details, Guardrail decision, and unified YAML diff",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var p domain.Proposal
			if err := apiCall(http.MethodGet, "/api/v1/proposals/"+url.PathEscape(args[0]), nil, &p); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(p)
			}
			req := p.RequiredReviewers
			if req < 1 {
				req = 1
			}
			fmt.Printf("Proposal:   %s (%s)\n", p.ID, p.Status)
			fmt.Printf("Title:      %s\n", p.Title)
			fmt.Printf("Cluster:    %s | Workload: %s/%s (%s)\n", p.ClusterID, p.Namespace, p.ResourceName, p.ResourceKind)
			fmt.Printf("Guardrail:  %s (%s) -> %s (%s)\n", p.PolicyName, p.PolicyID, p.Effect, p.DecisionReason)
			if len(p.Approvals) > 0 {
				fmt.Printf("Approvals:  %d/%d (%s)\n", len(p.Approvals), req, strings.Join(p.Approvals, ", "))
			} else {
				fmt.Printf("Approvals:  0/%d\n", req)
			}
			if p.PRURL != "" {
				fmt.Printf("Pull Req:   %s (branch: %s)\n", p.PRURL, p.GitBranch)
			}
			if p.ArgoSyncResult != "" {
				fmt.Printf("Argo Sync:  %s\n", p.ArgoSyncResult)
			}
			fmt.Printf("\n--- Unified Diff (%s) ---\n%s", p.FilePath, p.UnifiedDiff)
			return nil
		},
	}

	approveCmd := &cobra.Command{
		Use:   "approve <proposal-id>",
		Short: "Approve a proposed PR (merges via Git Bridge once required reviewers approve)",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var p domain.Proposal
			if err := apiCall(http.MethodPost, "/api/v1/proposals/"+url.PathEscape(args[0])+"/approve", map[string]any{}, &p); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(p)
			}
			req := p.RequiredReviewers
			if req < 1 {
				req = 1
			}
			if p.Status == domain.ProposalStatusProposed {
				fmt.Printf("Recorded approval for %s (%d/%d approvals; awaiting additional reviewer)\n", p.ID, len(p.Approvals), req)
				return nil
			}
			fmt.Printf("Approved %s (%d/%d approvals) -> status=%s commit=%s\n%s\n", p.ID, len(p.Approvals), req, p.Status, p.GitCommitSHA, p.ArgoSyncResult)
			return nil
		},
	}

	rejectCmd := &cobra.Command{
		Use:   "reject <proposal-id>",
		Short: "Reject a proposal and close its Pull Request without merging",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var p domain.Proposal
			if err := apiCall(http.MethodPost, "/api/v1/proposals/"+url.PathEscape(args[0])+"/reject", map[string]any{}, &p); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(p)
			}
			fmt.Printf("Rejected %s -> status=%s\n", p.ID, p.Status)
			return nil
		},
	}

	propCmd.AddCommand(listCmd, showCmd, approveCmd, rejectCmd)
	return propCmd
}

func newAuditCmd() *cobra.Command {
	audCmd := &cobra.Command{
		Use:   "audit",
		Short: "Query the immutable OpenCube audit trail",
	}
	var clusterID, proposalID string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List audit events",
		RunE: func(_ *cobra.Command, _ []string) error {
			vals := url.Values{}
			if clusterID != "" {
				vals.Set("cluster_id", clusterID)
			}
			if proposalID != "" {
				vals.Set("proposal_id", proposalID)
			}
			path := "/api/v1/audit-events"
			if enc := vals.Encode(); enc != "" {
				path += "?" + enc
			}
			var list []domain.AuditEvent
			if err := apiCall(http.MethodGet, path, nil, &list); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(list)
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "TIMESTAMP\tEVENT\tACTOR\tCLUSTER\tEFFECT\tGIT REF\tEVIDENCE")
			for _, ev := range list {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
					ev.Timestamp.Format(time.RFC3339), ev.EventType, ev.ActorID, ev.ClusterID, ev.Effect, ev.GitRef, ev.Evidence)
			}
			return tw.Flush()
		},
	}
	listCmd.Flags().StringVar(&clusterID, "cluster-id", "", "Filter by cluster ID")
	listCmd.Flags().StringVar(&proposalID, "proposal-id", "", "Filter by proposal ID")
	audCmd.AddCommand(listCmd)
	return audCmd
}
