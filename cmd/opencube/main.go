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
		newRancherCmd(),
		newTenantCmd(),
		newPolicyCmd(),
		newRunbookCmd(),
		newAgentCmd(),
		newSidecarCmd(),
		newSignalCmd(),
		newIncidentCmd(),
		newProposalCmd(),
		newAuditCmd(),
		newProvidersCmd(),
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

func writeFileAtomic0600(outPath string, data []byte) error {
	dir := filepath.Dir(outPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create parent directory: %w", err)
		}
	} else {
		dir = "."
	}
	tmp, err := os.CreateTemp(dir, ".opencube-kubeconfig-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("chmod temp file 0600: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, outPath); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}
	renamed = true
	return nil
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
	client := &http.Client{Timeout: 35 * time.Second}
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
	var email, name, role, tenantID string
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
				Token    string `json:"token"`
				ActorID  string `json:"actor_id"`
				Name     string `json:"name"`
				Role     string `json:"role"`
				TenantID string `json:"tenant_id"`
			}
			if err := apiCall(http.MethodPost, "/api/v1/auth/login", map[string]any{
				"email":     email,
				"name":      name,
				"role":      role,
				"tenant_id": tenantID,
			}, &res); err != nil {
				return err
			}
			if err := saveConfig(cliConfig{HubURL: cfg.HubURL, Token: res.Token, Actor: res.ActorID}); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(res)
			}
			fmt.Printf("Logged in to %s as %s (role=%s, tenant=%s)\n", cfg.HubURL, res.ActorID, res.Role, valueOrDash(res.TenantID))
			return nil
		},
	}
	cmd.Flags().StringVar(&email, "email", "sre@opencube.local", "Operator email")
	cmd.Flags().StringVar(&name, "name", "Platform SRE", "Operator display name")
	cmd.Flags().StringVar(&role, "role", "admin", "Role (admin, operator, viewer)")
	cmd.Flags().StringVar(&tenantID, "tenant-id", "default", "Tenant ID for dev login session")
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
			fmt.Printf("Tenants: %d | Clusters: %d (Healthy Agents: %d, Argo Synced: %d, Rancher Linked: %d)\n", ov.TotalTenants, ov.TotalClusters, ov.HealthyAgents, ov.SyncedClusters, ov.RancherClusters)
			fmt.Printf("Incidents: %d open | Proposals: %d pending, %d synced, %d denied\n", ov.OpenIncidents, ov.PendingProposals, ov.SyncedProposals, ov.DeniedProposals)
			fmt.Printf("Guardrail Policies: %d | Enabled Sidecars: %d | Immutable Audit Events: %d\n", ov.ActivePolicies, ov.EnabledSidecars, ov.TotalAuditEvents)
			return nil
		},
	}
}

func newClusterCmd() *cobra.Command {
	clusterCmd := &cobra.Command{
		Use:   "cluster",
		Short: "Manage imported Kubernetes clusters",
	}

	var tenantID, distro, env, apiServer, gitProvider, gitTopology, repoURL, policyRepoURL, baseBranch, manifestRoot, argoMode, argoURL, argoApp, monURL, promURL string
	importCmd := &cobra.Command{
		Use:   "import <name>",
		Short: "Import an existing Kubernetes cluster with GitOps + Guardrails",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var resp map[string]any
			err := apiCall(http.MethodPost, "/api/v1/clusters", map[string]any{
				"tenant_id":        tenantID,
				"name":             args[0],
				"distribution":     distro,
				"environment":      env,
				"api_server_url":   apiServer,
				"git_provider":     gitProvider,
				"git_topology":     gitTopology,
				"repo_url":         repoURL,
				"policy_repo_url":  policyRepoURL,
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
	importCmd.Flags().StringVar(&tenantID, "tenant-id", "", "Target tenant ID (defaults to principal tenant or 'default')")
	importCmd.Flags().StringVar(&distro, "distro", "eks", "Kubernetes distribution (eks, aks, gke, openshift, rke2, vanilla)")
	importCmd.Flags().StringVar(&env, "env", "production", "Environment (production, staging, dev)")
	importCmd.Flags().StringVar(&apiServer, "api-server", "", "Kubernetes API server URL")
	importCmd.Flags().StringVar(&gitProvider, "git-provider", "local", "Git provider (github, gitlab, local)")
	importCmd.Flags().StringVar(&gitTopology, "git-topology", "repo-per-cluster", "Git topology (repo-per-cluster, mono-repo, hub-of-hubs)")
	importCmd.Flags().StringVar(&repoURL, "repo-url", "", "GitOps repository URL")
	importCmd.Flags().StringVar(&policyRepoURL, "policy-repo-url", "", "Optional global policy repository URL (hub-of-hubs)")
	importCmd.Flags().StringVar(&baseBranch, "base-branch", "main", "Target GitOps base branch")
	importCmd.Flags().StringVar(&manifestRoot, "manifest-root", "workloads", "Manifest directory inside Git repo")
	importCmd.Flags().StringVar(&argoMode, "argo-mode", "byo", "Argo CD mode (byo or hub-managed)")
	importCmd.Flags().StringVar(&argoURL, "argo-url", "", "Existing Argo CD server URL")
	importCmd.Flags().StringVar(&argoApp, "argo-app", "", "Argo CD Application name")
	importCmd.Flags().StringVar(&monURL, "monitoring-url", "", "Grafana/Datadog workload dashboard URL")
	importCmd.Flags().StringVar(&promURL, "prometheus-url", "", "Prometheus API URL")

	var listTenantID string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List registered clusters",
		RunE: func(_ *cobra.Command, _ []string) error {
			path := "/api/v1/clusters"
			if listTenantID != "" {
				path += "?tenant_id=" + url.QueryEscape(listTenantID)
			}
			var list []domain.Cluster
			if err := apiCall(http.MethodGet, path, nil, &list); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(list)
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tTENANT\tNAME\tDISTRO\tENV\tAGENT\tGIT TOPOLOGY\tARGO SYNC")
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
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", c.ID, valueOrDash(c.TenantID), c.Name, c.Distribution, c.Environment, agentSt, topo, argoSt)
			}
			return tw.Flush()
		},
	}
	listCmd.Flags().StringVar(&listTenantID, "tenant-id", "", "Filter by tenant ID")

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

	capiManifestCmd := &cobra.Command{
		Use:   "capi-manifest <id-or-name>",
		Short: "Render CAPI + hardened RKE2 ClusterClass manifests for a CAPI-provisioned cluster",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var res struct {
				ClusterID string `json:"cluster_id"`
				Manifest  string `json:"manifest"`
			}
			if err := apiCall(http.MethodGet, "/api/v1/clusters/"+url.PathEscape(args[0])+"/capi-manifest", nil, &res); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(res)
			}
			fmt.Print(res.Manifest)
			return nil
		},
	}

	var kubeconfigOut string
	kubeconfigCmd := &cobra.Command{
		Use:   "kubeconfig <id-or-name>",
		Short: "Export OIDC-backed Kubernetes kubeconfig YAML for a registered cluster",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			outPath := strings.TrimSpace(kubeconfigOut)
			if cmd.Flags().Changed("output") && outPath == "" {
				return fmt.Errorf("--output path must not be empty")
			}
			var res struct {
				ClusterID      string `json:"cluster_id"`
				ClusterName    string `json:"cluster_name"`
				Filename       string `json:"filename"`
				KubeconfigYAML string `json:"kubeconfig_yaml"`
			}
			if err := apiCall(http.MethodGet, "/api/v1/clusters/"+url.PathEscape(args[0])+"/kubeconfig", nil, &res); err != nil {
				return err
			}
			if strings.TrimSpace(res.KubeconfigYAML) == "" {
				return fmt.Errorf("hub returned empty kubeconfig YAML for cluster %q", args[0])
			}
			if outPath != "" {
				if err := writeFileAtomic0600(outPath, []byte(res.KubeconfigYAML)); err != nil {
					return fmt.Errorf("write kubeconfig file: %w", err)
				}
				if flagJSON {
					return printJSON(res)
				}
				fmt.Printf("Exported kubeconfig for cluster %s (%s) to %s\n", res.ClusterName, res.ClusterID, outPath)
				return nil
			}
			if flagJSON {
				return printJSON(res)
			}
			fmt.Print(res.KubeconfigYAML)
			return nil
		},
	}
	kubeconfigCmd.Flags().StringVarP(&kubeconfigOut, "output", "o", "", "Write kubeconfig YAML to file (permissions 0600)")

	var provTenantID, provInfra, provK8sVer, provEnv, provRegion, provInstanceType, provClusterClass, provCAPINamespace, provGitProvider, provGitTopology, provRepoURL, provPolicyRepoURL, provBaseBranch, provManifestRoot, provArgoMode, provArgoURL, provArgoApp, provMonURL, provPromURL string
	var provWorkers, provCPNodes int
	provisionCmd := &cobra.Command{
		Use:   "provision <name>",
		Short: "Provision a new CAPI-backed Kubernetes cluster using the hardened RKE2 ClusterClass",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var resp map[string]any
			err := apiCall(http.MethodPost, "/api/v1/clusters/provision", map[string]any{
				"tenant_id":           provTenantID,
				"name":                args[0],
				"environment":         provEnv,
				"infra_provider":      provInfra,
				"kubernetes_version":  provK8sVer,
				"control_plane_nodes": provCPNodes,
				"worker_nodes":        provWorkers,
				"region":              provRegion,
				"instance_type":       provInstanceType,
				"cluster_class_name":  provClusterClass,
				"capi_namespace":      provCAPINamespace,
				"git_provider":        provGitProvider,
				"git_topology":        provGitTopology,
				"repo_url":            provRepoURL,
				"policy_repo_url":     provPolicyRepoURL,
				"base_branch":         provBaseBranch,
				"manifest_root":       provManifestRoot,
				"argo_mode":           provArgoMode,
				"argo_server_url":     provArgoURL,
				"argo_application":    provArgoApp,
				"monitoring_url":      provMonURL,
				"prometheus_url":      provPromURL,
			}, &resp)
			if err != nil {
				return err
			}
			if flagJSON {
				return printJSON(resp)
			}
			clsMap, _ := resp["cluster"].(map[string]any)
			polMap, _ := resp["default_policy"].(map[string]any)
			fmt.Printf("Provisioned CAPI RKE2 cluster %v (%v) [infra=%s, k8s=%s, workers=%d]\n", clsMap["name"], clsMap["id"], provInfra, provK8sVer, provWorkers)
			fmt.Printf("Default Guardrail attached: %v (effect=%v)\n", polMap["name"], polMap["effect"])
			fmt.Printf("Run 'opencube cluster capi-manifest %v' to inspect the CAPI ClusterClass & topology YAML.\n", clsMap["id"])
			return nil
		},
	}
	provisionCmd.Flags().StringVar(&provTenantID, "tenant-id", "", "Target tenant ID")
	provisionCmd.Flags().StringVar(&provInfra, "infra", "docker", "CAPI infrastructure provider (aws, azure, gcp, vsphere, docker)")
	provisionCmd.Flags().StringVar(&provK8sVer, "k8s-version", "v1.31.4+rke2r1", "Target Kubernetes / RKE2 version")
	provisionCmd.Flags().IntVar(&provWorkers, "workers", 3, "Worker topology replica count")
	provisionCmd.Flags().IntVar(&provCPNodes, "control-plane-nodes", 3, "Control-plane node count (odd: 1, 3, 5, 7)")
	provisionCmd.Flags().StringVar(&provEnv, "env", "production", "Environment (production, staging, dev)")
	provisionCmd.Flags().StringVar(&provRegion, "region", "", "Optional cloud region")
	provisionCmd.Flags().StringVar(&provInstanceType, "instance-type", "", "Optional machine instance type")
	provisionCmd.Flags().StringVar(&provClusterClass, "cluster-class", "", "Optional CAPI ClusterClass name (default: rke2-hardened-default)")
	provisionCmd.Flags().StringVar(&provCAPINamespace, "capi-namespace", "", "Optional CAPI management namespace (default: opencube-clusters)")
	provisionCmd.Flags().StringVar(&provGitProvider, "git-provider", "local", "Git provider (github, gitlab, local)")
	provisionCmd.Flags().StringVar(&provGitTopology, "git-topology", "repo-per-cluster", "Git topology (repo-per-cluster, mono-repo, hub-of-hubs)")
	provisionCmd.Flags().StringVar(&provRepoURL, "repo-url", "", "GitOps repository URL")
	provisionCmd.Flags().StringVar(&provPolicyRepoURL, "policy-repo-url", "", "Optional global policy repository URL (hub-of-hubs)")
	provisionCmd.Flags().StringVar(&provBaseBranch, "base-branch", "main", "Target GitOps base branch")
	provisionCmd.Flags().StringVar(&provManifestRoot, "manifest-root", "workloads", "Manifest directory inside Git repo")
	provisionCmd.Flags().StringVar(&provArgoMode, "argo-mode", "byo", "Argo CD mode (byo or hub-managed)")
	provisionCmd.Flags().StringVar(&provArgoURL, "argo-url", "", "Existing Argo CD server URL")
	provisionCmd.Flags().StringVar(&provArgoApp, "argo-app", "", "Argo CD Application name")
	provisionCmd.Flags().StringVar(&provMonURL, "monitoring-url", "", "Grafana/Datadog workload dashboard URL")
	provisionCmd.Flags().StringVar(&provPromURL, "prometheus-url", "", "Prometheus API URL")

	clusterCmd.AddCommand(importCmd, provisionCmd, listCmd, getCmd, deleteCmd, manifestCmd, capiManifestCmd, kubeconfigCmd)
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
		Short: "Apply a GuardrailPolicy YAML/JSON file (deny, propose, auto-git, or guarded cross-cluster)",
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

	var clusterID, tenantID string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List active GuardrailPolicies",
		RunE: func(_ *cobra.Command, _ []string) error {
			q := url.Values{}
			if clusterID != "" {
				q.Set("cluster_id", clusterID)
			}
			if tenantID != "" {
				q.Set("tenant_id", tenantID)
			}
			path := "/api/v1/policies"
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			var list []domain.GuardrailPolicy
			if err := apiCall(http.MethodGet, path, nil, &list); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(list)
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tTENANT\tNAME\tSCOPE\tCLUSTER\tEFFECT\tPRIORITY\tREVIEWERS")
			for _, p := range list {
				cls := p.ClusterID
				if cls == "" {
					cls = "*"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\n", p.ID, valueOrDash(p.TenantID), p.Name, p.Scope, cls, p.Effect, p.Priority, p.Constraints.RequiredReviewers)
			}
			return tw.Flush()
		},
	}
	listCmd.Flags().StringVar(&clusterID, "cluster-id", "", "Filter policies applicable to cluster")
	listCmd.Flags().StringVar(&tenantID, "tenant-id", "", "Filter policies by tenant ID (admin only)")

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
			if len(p.Constraints.AllowlistedRunbooks) > 0 {
				fmt.Printf("Runbooks:    %s (min_confidence=%.2f, signed_required=%v)\n",
					strings.Join(p.Constraints.AllowlistedRunbooks, ", "), p.Constraints.MinConfidence, p.Constraints.RequireSignedRunbook)
			}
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

func newSidecarCmd() *cobra.Command {
	scCmd := &cobra.Command{
		Use:   "sidecar",
		Short: "Manage opt-in least-privilege workload observer sidecars",
	}

	var enClusterID, enNS, enKind, enWorkload, enSA string
	var enMetricsPort, enLogTailLines int
	enableCmd := &cobra.Command{
		Use:   "enable [workload-name]",
		Short: "Enable opt-in observer sidecar for a workload (zero Git/LLM credentials)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			wl := enWorkload
			if wl == "" && len(args) == 1 {
				wl = args[0]
			}
			if strings.TrimSpace(wl) == "" {
				return fmt.Errorf("workload name is required (pass --workload <name> or positional argument)")
			}
			var sb domain.SidecarBinding
			if err := apiCall(http.MethodPost, "/api/v1/sidecars", map[string]any{
				"cluster_id":      enClusterID,
				"namespace":       enNS,
				"workload_kind":   enKind,
				"workload_name":   wl,
				"metrics_port":    enMetricsPort,
				"log_tail_lines":  enLogTailLines,
				"service_account": enSA,
			}, &sb); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(sb)
			}
			fmt.Printf("Enabled opt-in sidecar %s for %s %s/%s on cluster %s (metrics_port=%d, log_tail_lines=%d)\n",
				sb.ID, sb.WorkloadKind, sb.Namespace, sb.WorkloadName, sb.ClusterID, sb.MetricsPort, sb.LogTailLines)
			return nil
		},
	}
	enableCmd.Flags().StringVar(&enClusterID, "cluster-id", "", "Target cluster ID or name")
	enableCmd.Flags().StringVar(&enNS, "namespace", "default", "Workload namespace")
	enableCmd.Flags().StringVar(&enKind, "kind", "Deployment", "Workload kind (Deployment, StatefulSet, DaemonSet)")
	enableCmd.Flags().StringVar(&enWorkload, "workload", "", "Workload name")
	enableCmd.Flags().IntVar(&enMetricsPort, "metrics-port", 9090, "Local container metrics port to observe")
	enableCmd.Flags().IntVar(&enLogTailLines, "log-tail-lines", 200, "Max recent log lines buffered for anomaly context")
	enableCmd.Flags().StringVar(&enSA, "service-account", "", "Optional namespace-scoped ServiceAccount name")
	_ = enableCmd.MarkFlagRequired("cluster-id")

	var listClusterID string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List sidecar bindings",
		RunE: func(_ *cobra.Command, _ []string) error {
			path := "/api/v1/sidecars"
			if listClusterID != "" {
				path += "?cluster_id=" + url.QueryEscape(listClusterID)
			}
			var list []domain.SidecarBinding
			if err := apiCall(http.MethodGet, path, nil, &list); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(list)
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tCLUSTER\tWORKLOAD\tKIND\tENABLED\tMETRICS PORT\tLOG LINES")
			for _, sb := range list {
				fmt.Fprintf(tw, "%s\t%s\t%s/%s\t%s\t%v\t%d\t%d\n",
					sb.ID, sb.ClusterID, sb.Namespace, sb.WorkloadName, sb.WorkloadKind, sb.Enabled, sb.MetricsPort, sb.LogTailLines)
			}
			return tw.Flush()
		},
	}
	listCmd.Flags().StringVar(&listClusterID, "cluster-id", "", "Filter by cluster ID")

	disableCmd := &cobra.Command{
		Use:   "disable <sidecar-id>",
		Short: "Disable an opt-in workload sidecar binding",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var res map[string]any
			if err := apiCall(http.MethodDelete, "/api/v1/sidecars/"+url.PathEscape(args[0]), nil, &res); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(res)
			}
			fmt.Printf("Disabled sidecar binding %v\n", res["disabled"])
			return nil
		},
	}

	manifestCmd := &cobra.Command{
		Use:   "manifest <sidecar-id>",
		Short: "Render the Kubernetes SidecarInject CRD YAML for a sidecar binding",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var res struct {
				Sidecar  domain.SidecarBinding `json:"sidecar"`
				Manifest string                `json:"manifest"`
			}
			if err := apiCall(http.MethodGet, "/api/v1/sidecars/"+url.PathEscape(args[0])+"/manifest", nil, &res); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(res)
			}
			fmt.Print(res.Manifest)
			return nil
		},
	}

	scCmd.AddCommand(enableCmd, listCmd, disableCmd, manifestCmd)
	return scCmd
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

	investigateCmd := &cobra.Command{
		Use:   "investigate <incident-id>",
		Short: "Run BYO LLM or deterministic Root-Cause Analysis (RCA) on an incident",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var inc domain.Incident
			if err := apiCall(http.MethodPost, "/api/v1/incidents/"+url.PathEscape(args[0])+"/investigate", map[string]any{}, &inc); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(inc)
			}
			fmt.Printf("Incident:           %s (%s/%s — %s)\n", inc.ID, inc.Namespace, inc.ResourceName, inc.SignalType)
			if inc.RCA != nil {
				fmt.Printf("Provider / Model:   %s / %s\n", inc.RCA.Provider, inc.RCA.Model)
				fmt.Printf("Confidence:         %.2f\n", inc.RCA.Confidence)
				fmt.Printf("Root Cause:         %s\n", inc.RCA.RootCause)
				fmt.Printf("Recommended Action: %s\n", inc.RCA.RecommendedAction)
				fmt.Printf("Summary:            %s\n", inc.RCA.Summary)
			}
			return nil
		},
	}

	incCmd.AddCommand(listCmd, investigateCmd)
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
				var approvals string
				if p.Effect == domain.PolicyEffectAutoGit {
					approvals = "auto-git"
				} else {
					req := p.RequiredReviewers
					if req < 1 {
						req = 1
					}
					approvals = fmt.Sprintf("%d/%d", len(p.Approvals), req)
				}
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
			if p.Confidence > 0 {
				fmt.Printf("Confidence: %.2f\n", p.Confidence)
			}
			if p.RCASummary != "" {
				fmt.Printf("RCA:        %s\n", p.RCASummary)
			}
			if p.Effect == domain.PolicyEffectAutoGit {
				if p.ApprovedBy != "" {
					fmt.Printf("Approvals:  autonomous (auto-git: %s)\n", p.ApprovedBy)
				} else {
					fmt.Printf("Approvals:  autonomous (auto-git)\n")
				}
			} else if len(p.Approvals) > 0 {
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

	var ccClusterIDs, ccSelectorRaw, ccTenantID, ccSigType, ccSeverity, ccNS, ccKind, ccResource, ccMessage string
	crossClusterCmd := &cobra.Command{
		Use:   "cross-cluster",
		Short: "Coordinate a staged (canary-first) GitOps remediation proposal across multiple clusters",
		RunE: func(_ *cobra.Command, _ []string) error {
			var ids []string
			for _, part := range strings.Split(ccClusterIDs, ",") {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					ids = append(ids, trimmed)
				}
			}
			selector := map[string]string{}
			for _, kv := range strings.Split(ccSelectorRaw, ",") {
				kv = strings.TrimSpace(kv)
				if kv == "" {
					continue
				}
				parts := strings.SplitN(kv, "=", 2)
				if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" {
					return fmt.Errorf("invalid --selector entry %q: expected key=value", kv)
				}
				selector[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
			}
			var resp struct {
				CoordinationID   string            `json:"coordination_id"`
				AffectedClusters int               `json:"affected_clusters"`
				CanaryClusterID  string            `json:"canary_cluster_id"`
				Proposals        []domain.Proposal `json:"proposals"`
			}
			if err := apiCall(http.MethodPost, "/api/v1/proposals/cross-cluster", map[string]any{
				"cluster_ids":    ids,
				"label_selector": selector,
				"tenant_id":      ccTenantID,
				"signal_type":    ccSigType,
				"severity":       ccSeverity,
				"namespace":      ccNS,
				"kind":           ccKind,
				"resource_name":  ccResource,
				"message":        ccMessage,
			}, &resp); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(resp)
			}
			fmt.Printf("Coordinated rollout %s across %d cluster(s) (canary=%s)\n", resp.CoordinationID, resp.AffectedClusters, resp.CanaryClusterID)
			for _, p := range resp.Proposals {
				stage := "follower"
				if p.IsCanary {
					stage = "canary"
				}
				fmt.Printf("  - [%s] %s on %s: effect=%s status=%s reviewers=%d pr=%s\n",
					stage, p.ID, p.ClusterID, p.Effect, p.Status, p.RequiredReviewers, valueOrDash(p.PRURL))
			}
			return nil
		},
	}
	crossClusterCmd.Flags().StringVar(&ccClusterIDs, "cluster-ids", "", "Comma-separated cluster IDs or names")
	crossClusterCmd.Flags().StringVar(&ccSelectorRaw, "selector", "", "Comma-separated label selector key=value pairs")
	crossClusterCmd.Flags().StringVar(&ccTenantID, "tenant-id", "", "Optional tenant ID filter")
	crossClusterCmd.Flags().StringVar(&ccSigType, "signal-type", "OOMKilled", "Target remediation signal type")
	crossClusterCmd.Flags().StringVar(&ccSeverity, "severity", "high", "Severity (low, medium, high, critical)")
	crossClusterCmd.Flags().StringVar(&ccNS, "namespace", "payments", "Workload namespace")
	crossClusterCmd.Flags().StringVar(&ccKind, "kind", "Deployment", "Workload kind")
	crossClusterCmd.Flags().StringVar(&ccResource, "resource", "", "Target workload name")
	crossClusterCmd.Flags().StringVar(&ccMessage, "message", "", "Optional rationale message")
	_ = crossClusterCmd.MarkFlagRequired("resource")

	var verifyRegress bool
	var verifyReason string
	verifyCmd := &cobra.Command{
		Use:   "verify <proposal-id>",
		Short: "Verify post-merge soak health for a proposal (or mark regressed to trigger git revert)",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var p domain.Proposal
			if err := apiCall(http.MethodPost, "/api/v1/proposals/"+url.PathEscape(args[0])+"/verify", map[string]any{
				"regress": verifyRegress,
				"reason":  verifyReason,
			}, &p); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(p)
			}
			if p.Status == domain.ProposalStatusRolledBack {
				fmt.Printf("Proposal %s marked regressed and rolled back -> commit=%s reason=%s\n", p.ID, p.RollbackCommitSHA, p.RollbackReason)
			} else {
				fmt.Printf("Verified proposal %s -> status=%s verified_by=%s\n", p.ID, p.Status, p.VerifiedBy)
			}
			return nil
		},
	}
	verifyCmd.Flags().BoolVar(&verifyRegress, "regress", false, "Mark proposal as regressed and trigger immediate git revert rollback")
	verifyCmd.Flags().StringVar(&verifyReason, "reason", "", "Optional rollback reason when --regress is set")

	var rollbackReason string
	rollbackCmd := &cobra.Command{
		Use:   "rollback <proposal-id>",
		Short: "Roll back a merged proposal via git revert",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var p domain.Proposal
			if err := apiCall(http.MethodPost, "/api/v1/proposals/"+url.PathEscape(args[0])+"/rollback", map[string]any{
				"reason": rollbackReason,
			}, &p); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(p)
			}
			fmt.Printf("Rolled back proposal %s -> status=%s revert_commit=%s\n", p.ID, p.Status, p.RollbackCommitSHA)
			return nil
		},
	}
	rollbackCmd.Flags().StringVar(&rollbackReason, "reason", "", "Reason for rolling back the merged proposal")

	propCmd.AddCommand(listCmd, showCmd, approveCmd, rejectCmd, verifyCmd, rollbackCmd, crossClusterCmd)
	return propCmd
}

func newRunbookCmd() *cobra.Command {
	rbCmd := &cobra.Command{
		Use:   "runbook",
		Short: "Manage declarative custom remediation Runbooks",
	}

	var file string
	var sign bool
	applyCmd := &cobra.Command{
		Use:   "apply -f <runbook.yaml>",
		Short: "Apply a Runbook YAML/JSON manifest (optionally HMAC-signed by platform admin)",
		RunE: func(_ *cobra.Command, _ []string) error {
			raw, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			dec := yaml.NewDecoder(bytes.NewReader(raw))
			var applied []domain.Runbook
			endpoint := "/api/v1/runbooks"
			if sign {
				endpoint += "?sign=true"
			}
			for {
				var doc any
				err := dec.Decode(&doc)
				if err == io.EOF {
					break
				}
				if err != nil {
					return fmt.Errorf("parse runbook file: %w", err)
				}
				if doc == nil {
					continue
				}
				var saved domain.Runbook
				if err := apiCall(http.MethodPost, endpoint, doc, &saved); err != nil {
					return err
				}
				applied = append(applied, saved)
				if !flagJSON {
					fmt.Printf("Applied Runbook %s (%s) tenant=%s action=%s strategy=%s signed=%v enabled=%v\n",
						saved.Name, saved.ID, saved.TenantID, saved.Action, saved.PatchStrategy, saved.SignatureVerified, saved.Enabled)
				}
			}
			if flagJSON {
				return printJSON(applied)
			}
			return nil
		},
	}
	applyCmd.Flags().StringVarP(&file, "file", "f", "", "Path to Runbook YAML or JSON file")
	applyCmd.Flags().BoolVar(&sign, "sign", false, "Request Hub HMAC-SHA256 cryptographic signature (admin only)")
	_ = applyCmd.MarkFlagRequired("file")

	var tenantID, clusterID string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List custom Runbooks",
		RunE: func(_ *cobra.Command, _ []string) error {
			q := url.Values{}
			if tenantID != "" {
				q.Set("tenant_id", tenantID)
			}
			if clusterID != "" {
				q.Set("cluster_id", clusterID)
			}
			path := "/api/v1/runbooks"
			if enc := q.Encode(); enc != "" {
				path += "?" + enc
			}
			var list []domain.Runbook
			if err := apiCall(http.MethodGet, path, nil, &list); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(list)
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tTENANT\tNAME\tACTION\tSTRATEGY\tSIGNALS\tSIGNED\tENABLED")
			for _, rb := range list {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%v\t%v\n",
					rb.ID, rb.TenantID, rb.Name, rb.Action, rb.PatchStrategy, strings.Join(rb.SignalTypes, ","), rb.SignatureVerified, rb.Enabled)
			}
			return tw.Flush()
		},
	}
	listCmd.Flags().StringVar(&tenantID, "tenant-id", "", "Filter by tenant ID")
	listCmd.Flags().StringVar(&clusterID, "cluster-id", "", "Filter by cluster ID")

	getCmd := &cobra.Command{
		Use:   "get <runbook-id-or-name>",
		Short: "Show details of a custom Runbook",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var rb domain.Runbook
			if err := apiCall(http.MethodGet, "/api/v1/runbooks/"+url.PathEscape(args[0]), nil, &rb); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(rb)
			}
			fmt.Printf("Runbook:   %s (%s)\n", rb.Name, rb.ID)
			fmt.Printf("Tenant:    %s | Cluster: %s\n", rb.TenantID, valueOrDash(rb.ClusterID))
			fmt.Printf("Signals:   %s | Namespace: %s\n", strings.Join(rb.SignalTypes, ", "), rb.NamespacePattern)
			fmt.Printf("Action:    %s | Strategy: %s | Confidence: %.2f | Priority: %d\n", rb.Action, rb.PatchStrategy, rb.Confidence, rb.Priority)
			fmt.Printf("Signed:    %v | Enabled: %v\n", rb.SignatureVerified, rb.Enabled)
			if len(rb.PatchParams) > 0 {
				fmt.Printf("Params:    %v\n", rb.PatchParams)
			}
			return nil
		},
	}

	deleteCmd := &cobra.Command{
		Use:   "delete <runbook-id-or-name>",
		Short: "Delete a custom Runbook (admin only)",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var resp map[string]string
			if err := apiCall(http.MethodDelete, "/api/v1/runbooks/"+url.PathEscape(args[0]), nil, &resp); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(resp)
			}
			fmt.Printf("Deleted Runbook %s (%s)\n", resp["name"], resp["deleted"])
			return nil
		},
	}

	rbCmd.AddCommand(applyCmd, listCmd, getCmd, deleteCmd)
	return rbCmd
}

func newRancherCmd() *cobra.Command {
	rCmd := &cobra.Command{
		Use:   "rancher",
		Short: "Discover and link Rancher-managed clusters into OpenCube (admin-only; Argo CD GitOps only; Fleet never used)",
	}

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "Preview discoverable clusters from optional Rancher /v3/clusters inventory (admin-only)",
		RunE: func(_ *cobra.Command, _ []string) error {
			var resp struct {
				RancherURL string `json:"rancher_url"`
				Clusters   []struct {
					RancherID         string `json:"rancher_id"`
					Name              string `json:"name"`
					Distribution      string `json:"distribution"`
					State             string `json:"state"`
					NodeCount         int    `json:"node_count"`
					KubernetesVersion string `json:"kubernetes_version"`
					Linked            bool   `json:"linked"`
					OpenCubeClusterID string `json:"opencube_cluster_id"`
					TenantID          string `json:"tenant_id"`
					RancherUIURL      string `json:"rancher_ui_url"`
				} `json:"clusters"`
			}
			if err := apiCall(http.MethodGet, "/api/v1/rancher/clusters", nil, &resp); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(resp)
			}
			fmt.Printf("Rancher Inventory (%s):\n", resp.RancherURL)
			tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "RANCHER ID\tNAME\tDISTRO\tSTATE\tNODES\tK8S VERSION\tLINKED\tTENANT\tOPENCUBE ID")
			for _, c := range resp.Clusters {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%v\t%s\t%s\n",
					c.RancherID, c.Name, c.Distribution, c.State, c.NodeCount, valueOrDash(c.KubernetesVersion), c.Linked, valueOrDash(c.TenantID), valueOrDash(c.OpenCubeClusterID))
			}
			return tw.Flush()
		},
	}

	var clusterIDsRaw, tenantID, env, gitProvider, gitTopology, repoURL, repoTemplate, policyRepoURL, baseBranch, manifestRoot, argoMode, argoURL, argoProject string
	syncCmd := &cobra.Command{
		Use:   "sync",
		Short: "Link Rancher clusters into OpenCube with Git + Argo CD bindings and default propose-only Guardrails (admin-only)",
		RunE: func(_ *cobra.Command, _ []string) error {
			var ids []string
			for _, part := range strings.Split(clusterIDsRaw, ",") {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					ids = append(ids, trimmed)
				}
			}
			var resp struct {
				RancherURL string           `json:"rancher_url"`
				Synced     []map[string]any `json:"synced"`
				Skipped    []string         `json:"skipped"`
			}
			if err := apiCall(http.MethodPost, "/api/v1/rancher/sync", map[string]any{
				"cluster_ids":       ids,
				"tenant_id":         tenantID,
				"environment":       env,
				"git_provider":      gitProvider,
				"git_topology":      gitTopology,
				"repo_url":          repoURL,
				"repo_url_template": repoTemplate,
				"policy_repo_url":   policyRepoURL,
				"base_branch":       baseBranch,
				"manifest_root":     manifestRoot,
				"argo_mode":         argoMode,
				"argo_server_url":   argoURL,
				"argo_project":      argoProject,
			}, &resp); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(resp)
			}
			fmt.Printf("Synced %d Rancher cluster(s) into OpenCube (skipped %d already linked)\n", len(resp.Synced), len(resp.Skipped))
			for _, item := range resp.Synced {
				cls, _ := item["cluster"].(map[string]any)
				fmt.Printf("  - %v (%v) [rancher_id=%v, ui=%v]\n", cls["name"], cls["id"], cls["rancher_cluster_id"], cls["rancher_ui_url"])
			}
			return nil
		},
	}
	syncCmd.Flags().StringVar(&clusterIDsRaw, "cluster-ids", "", "Comma-separated Rancher cluster IDs to sync (empty = all unlinked)")
	syncCmd.Flags().StringVar(&tenantID, "tenant-id", "", "Target OpenCube tenant ID")
	syncCmd.Flags().StringVar(&env, "env", "", "Default environment override (production, staging, dev)")
	syncCmd.Flags().StringVar(&gitProvider, "git-provider", "local", "Git provider (local, github, gitlab)")
	syncCmd.Flags().StringVar(&gitTopology, "git-topology", "repo-per-cluster", "Git topology (repo-per-cluster, mono-repo, hub-of-hubs)")
	syncCmd.Flags().StringVar(&repoURL, "repo-url", "", "GitOps repository URL")
	syncCmd.Flags().StringVar(&repoTemplate, "repo-url-template", "", "Optional GitOps repo URL template e.g. https://github.com/acme/%s-gitops")
	syncCmd.Flags().StringVar(&policyRepoURL, "policy-repo-url", "", "Optional global policy repo URL (hub-of-hubs)")
	syncCmd.Flags().StringVar(&baseBranch, "base-branch", "main", "Git base branch")
	syncCmd.Flags().StringVar(&manifestRoot, "manifest-root", "workloads", "Manifest directory inside Git repo")
	syncCmd.Flags().StringVar(&argoMode, "argo-mode", "byo", "Argo CD mode (byo or hub-managed; Fleet is forbidden)")
	syncCmd.Flags().StringVar(&argoURL, "argo-url", "", "Optional Argo CD server URL")
	syncCmd.Flags().StringVar(&argoProject, "argo-project", "opencube-managed", "Argo CD AppProject name")

	rCmd.AddCommand(listCmd, syncCmd)
	return rCmd
}

func newTenantCmd() *cobra.Command {
	tCmd := &cobra.Command{
		Use:   "tenant",
		Short: "Manage OpenCube soft multi-tenancy & hub-of-hubs Git org boundaries",
	}

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List tenants visible to the current principal",
		RunE: func(_ *cobra.Command, _ []string) error {
			var list []domain.Tenant
			if err := apiCall(http.MethodGet, "/api/v1/tenants", nil, &list); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(list)
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tSLUG\tNAME\tMAX CLUSTERS\tALLOWED GIT ORGS\tGLOBAL POLICY REPO")
			for _, t := range list {
				orgs := "-"
				if len(t.AllowedGitOrgs) > 0 {
					orgs = strings.Join(t.AllowedGitOrgs, ",")
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n",
					t.ID, t.Slug, t.Name, t.MaxClusters, orgs, valueOrDash(t.GlobalPolicyRepoURL))
			}
			return tw.Flush()
		},
	}

	var name, globalPolicyRepo, allowedOrgsRaw string
	var maxClusters int
	createCmd := &cobra.Command{
		Use:   "create <slug>",
		Short: "Create a tenant with optional Git org boundaries and cluster quota (admin only)",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			slug := strings.TrimSpace(args[0])
			if name == "" {
				name = slug
			}
			var orgs []string
			for _, part := range strings.Split(allowedOrgsRaw, ",") {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					orgs = append(orgs, trimmed)
				}
			}
			var created domain.Tenant
			if err := apiCall(http.MethodPost, "/api/v1/tenants", map[string]any{
				"id":                     slug,
				"slug":                   slug,
				"name":                   name,
				"global_policy_repo_url": globalPolicyRepo,
				"allowed_git_orgs":       orgs,
				"max_clusters":           maxClusters,
			}, &created); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(created)
			}
			fmt.Printf("Created tenant %s (slug=%s, max_clusters=%d)\n", created.Name, created.Slug, created.MaxClusters)
			return nil
		},
	}
	createCmd.Flags().StringVar(&name, "name", "", "Human-readable tenant display name")
	createCmd.Flags().StringVar(&globalPolicyRepo, "global-policy-repo-url", "", "Global policy Git repository URL for hub-of-hubs inheritance")
	createCmd.Flags().StringVar(&allowedOrgsRaw, "allowed-git-orgs", "", "Comma-separated allowed GitHub/GitLab orgs/groups")
	createCmd.Flags().IntVar(&maxClusters, "max-clusters", 0, "Maximum clusters allowed in tenant (0 = unlimited)")

	deleteCmd := &cobra.Command{
		Use:   "delete <tenant-id>",
		Short: "Delete a tenant (admin only; 'default' tenant cannot be deleted)",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var res map[string]any
			if err := apiCall(http.MethodDelete, "/api/v1/tenants/"+url.PathEscape(args[0]), nil, &res); err != nil {
				return err
			}
			if flagJSON {
				return printJSON(res)
			}
			fmt.Printf("Deleted tenant %v\n", res["deleted"])
			return nil
		},
	}

	tCmd.AddCommand(listCmd, createCmd, deleteCmd)
	return tCmd
}

func newProvidersCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "providers",
		Short: "Inspect registered signal, Git, CAPI, LLM, lifecycle, and identity providers & compatibility matrix",
		RunE: func(_ *cobra.Command, _ []string) error {
			var cat map[string]any
			if err := apiCall(http.MethodGet, "/api/v1/providers", nil, &cat); err != nil {
				return err
			}
			return printJSON(cat)
		},
	}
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
