package gitbridge

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bugosvi/Opencube/internal/domain"
)

type PRResult struct {
	Branch    string `json:"branch"`
	CommitSHA string `json:"commit_sha"`
	PRNumber  int    `json:"pr_number"`
	PRURL     string `json:"pr_url"`
}

type Config struct {
	GitHubAPIBase string // default https://api.github.com
	GitHubToken   string
	GitLabAPIBase string // default https://gitlab.com/api/v4
	GitLabToken   string
	LocalReposDir string // base directory when local_path is relative/auto
	HTTPClient    *http.Client
}

type Bridge struct {
	cfg     Config
	localMu sync.Mutex
}

func NewBridge(cfg Config) *Bridge {
	if cfg.GitHubAPIBase == "" {
		cfg.GitHubAPIBase = "https://api.github.com"
	}
	if cfg.GitLabAPIBase == "" {
		cfg.GitLabAPIBase = "https://gitlab.com/api/v4"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 15 * time.Second}
	}
	return &Bridge{cfg: cfg}
}

func enforceBindingBoundary(binding *domain.GitBinding, proposal *domain.Proposal) error {
	if binding == nil {
		return errors.New("missing git binding for cluster")
	}
	if proposal.ClusterID == "" || binding.ClusterID != proposal.ClusterID {
		return fmt.Errorf("git bridge boundary violation: proposal cluster %q does not match git binding cluster %q", proposal.ClusterID, binding.ClusterID)
	}
	if proposal.Effect != domain.PolicyEffectPropose {
		return fmt.Errorf("git bridge V1 boundary: only 'propose' effect may open PRs (got %q)", proposal.Effect)
	}
	return nil
}

func (b *Bridge) ReadManifest(ctx context.Context, binding *domain.GitBinding, relPath string) (string, bool) {
	if binding == nil {
		return "", false
	}
	switch binding.Provider {
	case domain.GitProviderLocal:
		repoPath := b.resolveLocalPath(binding)
		out, err := runGit(ctx, repoPath, "show", fmt.Sprintf("%s:%s", binding.BaseBranch, relPath))
		if err != nil {
			return "", false
		}
		return out, true
	case domain.GitProviderGitHub:
		owner, repo := parseOwnerRepo(binding)
		if owner == "" || repo == "" {
			return "", false
		}
		u := fmt.Sprintf("%s/repos/%s/%s/contents/%s?ref=%s",
			strings.TrimRight(b.cfg.GitHubAPIBase, "/"), owner, repo, relPath, url.QueryEscape(binding.BaseBranch))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return "", false
		}
		b.setGitHubHeaders(req)
		resp, err := b.cfg.HTTPClient.Do(req)
		if err != nil {
			return "", false
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", false
		}
		var payload struct {
			Content  string `json:"content"`
			Encoding string `json:"encoding"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
			return "", false
		}
		if payload.Encoding == "base64" {
			raw, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(payload.Content, "\n", ""))
			if err == nil {
				return string(raw), true
			}
		}
		return "", false
	case domain.GitProviderGitLab:
		proj := parseGitLabProject(binding)
		if proj == "" {
			return "", false
		}
		u := fmt.Sprintf("%s/projects/%s/repository/files/%s/raw?ref=%s",
			strings.TrimRight(b.cfg.GitLabAPIBase, "/"),
			url.PathEscape(proj),
			url.PathEscape(relPath),
			url.QueryEscape(binding.BaseBranch),
		)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return "", false
		}
		b.setGitLabHeaders(req)
		resp, err := b.cfg.HTTPClient.Do(req)
		if err != nil {
			return "", false
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", false
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return "", false
		}
		return string(body), true
	default:
		return "", false
	}
}

func (b *Bridge) OpenProposalPR(ctx context.Context, binding *domain.GitBinding, proposal *domain.Proposal) (*PRResult, error) {
	if err := enforceBindingBoundary(binding, proposal); err != nil {
		return nil, err
	}
	switch binding.Provider {
	case domain.GitProviderLocal:
		return b.openLocalPR(ctx, binding, proposal)
	case domain.GitProviderGitHub:
		return b.openGitHubPR(ctx, binding, proposal)
	case domain.GitProviderGitLab:
		return b.openGitLabMR(ctx, binding, proposal)
	default:
		return nil, fmt.Errorf("unsupported git provider %q", binding.Provider)
	}
}

func (b *Bridge) MergeProposalPR(ctx context.Context, binding *domain.GitBinding, proposal *domain.Proposal, approvedBy string) (string, error) {
	if binding == nil || binding.ClusterID != proposal.ClusterID {
		return "", errors.New("git binding mismatch on merge")
	}
	if strings.TrimSpace(approvedBy) == "" {
		return "", errors.New("human approver identity is required in V1")
	}
	switch binding.Provider {
	case domain.GitProviderLocal:
		return b.mergeLocalPR(ctx, binding, proposal, approvedBy)
	case domain.GitProviderGitHub:
		return b.mergeGitHubPR(ctx, binding, proposal, approvedBy)
	case domain.GitProviderGitLab:
		return b.mergeGitLabMR(ctx, binding, proposal, approvedBy)
	default:
		return "", fmt.Errorf("unsupported git provider %q", binding.Provider)
	}
}

func (b *Bridge) CloseProposalPR(ctx context.Context, binding *domain.GitBinding, proposal *domain.Proposal, rejectedBy string) error {
	if binding == nil || binding.ClusterID != proposal.ClusterID {
		return errors.New("git binding mismatch on close")
	}
	switch binding.Provider {
	case domain.GitProviderLocal:
		return b.closeLocalPR(ctx, binding, proposal, rejectedBy)
	case domain.GitProviderGitHub:
		return b.closeGitHubPR(ctx, binding, proposal)
	case domain.GitProviderGitLab:
		return b.closeGitLabMR(ctx, binding, proposal)
	default:
		return fmt.Errorf("unsupported git provider %q", binding.Provider)
	}
}

func prBodyMarkdown(p *domain.Proposal) string {
	return fmt.Sprintf(`## OpenCube Safe Remediation Proposal (%s)

- **Cluster:** %s
- **Workload:** %s/%s (namespace: %s)
- **Rule:** %s (%s)
- **Severity:** %s
- **Guardrail Policy:** %s (%s) — effect: %s
- **Required Reviewers:** %d
- **Initiating Actor:** %s

### Rationale
%s
`, p.ID, p.ClusterID, p.ResourceKind, p.ResourceName, p.Namespace, p.RuleID, p.Action, p.Severity, p.PolicyName, p.PolicyID, p.Effect, p.RequiredReviewers, p.ActorID, p.Rationale)
}

// --- Local Git Repository Provider (real git branches, commits, and merges) ---

func (b *Bridge) resolveLocalPath(binding *domain.GitBinding) string {
	if binding.LocalPath != "" {
		return binding.LocalPath
	}
	base := b.cfg.LocalReposDir
	if base == "" {
		base = filepath.Join(os.TempDir(), "opencube-gitops-repos")
	}
	return filepath.Join(base, binding.ClusterID)
}

func (b *Bridge) EnsureLocalRepo(ctx context.Context, binding *domain.GitBinding) (string, error) {
	b.localMu.Lock()
	defer b.localMu.Unlock()

	repoPath := b.resolveLocalPath(binding)
	if _, err := os.Stat(filepath.Join(repoPath, ".git")); err == nil {
		return repoPath, nil
	}
	if err := os.MkdirAll(repoPath, 0o755); err != nil {
		return "", err
	}
	baseBranch := binding.BaseBranch
	if baseBranch == "" {
		baseBranch = "main"
	}
	if _, err := runGit(ctx, repoPath, "init", "-b", baseBranch); err != nil {
		return "", err
	}
	readmePath := filepath.Join(repoPath, "README.md")
	content := fmt.Sprintf("# GitOps Desired State Repository (%s)\n\nManaged via Argo CD and OpenCube Git Bridge (%s topology).\n", binding.ClusterID, binding.Topology)
	if err := os.WriteFile(readmePath, []byte(content), 0o644); err != nil {
		return "", err
	}
	if _, err := runGit(ctx, repoPath, "add", "README.md"); err != nil {
		return "", err
	}
	if _, err := runGit(ctx, repoPath, "-c", "user.name=OpenCube Bootstrap", "-c", "user.email=gitbridge@opencube.io", "commit", "-m", "chore: bootstrap cluster GitOps repository"); err != nil {
		return "", err
	}
	return repoPath, nil
}

func (b *Bridge) openLocalPR(ctx context.Context, binding *domain.GitBinding, p *domain.Proposal) (*PRResult, error) {
	repoPath, err := b.EnsureLocalRepo(ctx, binding)
	if err != nil {
		return nil, err
	}

	b.localMu.Lock()
	defer b.localMu.Unlock()

	baseBranch := binding.BaseBranch
	if baseBranch == "" {
		baseBranch = "main"
	}
	branch := fmt.Sprintf("opencube/propose/%s", p.ID)

	if _, err := runGit(ctx, repoPath, "checkout", baseBranch); err != nil {
		return nil, err
	}
	if _, err := runGit(ctx, repoPath, "checkout", "-B", branch); err != nil {
		return nil, err
	}

	fullFile := filepath.Join(repoPath, filepath.FromSlash(p.FilePath))
	if err := os.MkdirAll(filepath.Dir(fullFile), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(fullFile, []byte(p.ProposedManifest), 0o644); err != nil {
		return nil, err
	}
	if _, err := runGit(ctx, repoPath, "add", p.FilePath); err != nil {
		return nil, err
	}
	commitMsg := fmt.Sprintf("propose(%s): %s\n\nProposal-ID: %s\nPolicy-ID: %s\nActor: %s", p.Namespace, p.Title, p.ID, p.PolicyID, p.ActorID)
	if _, err := runGit(ctx, repoPath, "-c", "user.name=OpenCube Git Bridge", "-c", "user.email=gitbridge@opencube.io", "commit", "-m", commitMsg); err != nil {
		return nil, err
	}
	shaOut, err := runGit(ctx, repoPath, "rev-parse", "HEAD")
	if err != nil {
		return nil, err
	}
	sha := strings.TrimSpace(shaOut)

	// Return working tree cleanly to baseBranch so baseBranch remains untouched until human approval!
	if _, err := runGit(ctx, repoPath, "checkout", baseBranch); err != nil {
		return nil, err
	}

	prDir := filepath.Join(repoPath, ".git", "opencube-prs")
	_ = os.MkdirAll(prDir, 0o755)
	entries, _ := os.ReadDir(prDir)
	prNum := len(entries) + 1
	meta, _ := json.MarshalIndent(map[string]any{
		"pr_number":   prNum,
		"proposal_id": p.ID,
		"branch":      branch,
		"base":        baseBranch,
		"commit_sha":  sha,
		"state":       "open",
		"title":       p.Title,
		"body":        prBodyMarkdown(p),
	}, "", "  ")
	_ = os.WriteFile(filepath.Join(prDir, fmt.Sprintf("%d.json", prNum)), meta, 0o644)

	repoLink := strings.TrimRight(binding.RepoURL, "/")
	if repoLink == "" {
		repoLink = "https://git.opencube.local/" + binding.ClusterID
	}
	return &PRResult{
		Branch:    branch,
		CommitSHA: sha,
		PRNumber:  prNum,
		PRURL:     fmt.Sprintf("%s/pull/%d", repoLink, prNum),
	}, nil
}

func (b *Bridge) mergeLocalPR(ctx context.Context, binding *domain.GitBinding, p *domain.Proposal, approvedBy string) (string, error) {
	b.localMu.Lock()
	defer b.localMu.Unlock()

	repoPath := b.resolveLocalPath(binding)
	baseBranch := binding.BaseBranch
	if baseBranch == "" {
		baseBranch = "main"
	}
	if _, err := runGit(ctx, repoPath, "checkout", baseBranch); err != nil {
		return "", err
	}
	mergeMsg := fmt.Sprintf("Merge pull request #%d from %s\n\n%s\nApproved-By: %s", p.PRNumber, p.GitBranch, p.Title, approvedBy)
	if _, err := runGit(ctx, repoPath, "-c", "user.name=OpenCube Git Bridge", "-c", "user.email=gitbridge@opencube.io", "merge", "--no-ff", p.GitBranch, "-m", mergeMsg); err != nil {
		return "", err
	}
	shaOut, err := runGit(ctx, repoPath, "rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(shaOut), nil
}

func (b *Bridge) closeLocalPR(_ context.Context, binding *domain.GitBinding, p *domain.Proposal, rejectedBy string) error {
	b.localMu.Lock()
	defer b.localMu.Unlock()
	repoPath := b.resolveLocalPath(binding)
	prFile := filepath.Join(repoPath, ".git", "opencube-prs", fmt.Sprintf("%d.json", p.PRNumber))
	meta, _ := json.MarshalIndent(map[string]any{
		"pr_number":   p.PRNumber,
		"proposal_id": p.ID,
		"state":       "closed",
		"rejected_by": rejectedBy,
	}, "", "  ")
	return os.WriteFile(prFile, meta, 0o644)
}

func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %v: %w (%s)", args, err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// --- GitHub REST API v3 Provider ---

func (b *Bridge) openGitHubPR(ctx context.Context, binding *domain.GitBinding, p *domain.Proposal) (*PRResult, error) {
	owner, repo := parseOwnerRepo(binding)
	if owner == "" || repo == "" {
		return nil, fmt.Errorf("cannot parse GitHub owner/repo from %q", binding.RepoURL)
	}
	apiBase := strings.TrimRight(b.cfg.GitHubAPIBase, "/")
	baseBranch := binding.BaseBranch
	if baseBranch == "" {
		baseBranch = "main"
	}

	// 1. Resolve base branch SHA
	var refResp struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := b.doJSON(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s/%s/git/ref/heads/%s", apiBase, owner, repo, baseBranch), nil, &refResp, true); err != nil {
		return nil, fmt.Errorf("github get base branch: %w", err)
	}

	// 2. Create proposal branch
	branch := fmt.Sprintf("opencube/propose/%s", p.ID)
	createRefBody := map[string]any{
		"ref": "refs/heads/" + branch,
		"sha": refResp.Object.SHA,
	}
	if err := b.doJSON(ctx, http.MethodPost, fmt.Sprintf("%s/repos/%s/%s/git/refs", apiBase, owner, repo), createRefBody, nil, true); err != nil {
		return nil, fmt.Errorf("github create branch: %w", err)
	}

	// 3. Check if file already exists on baseBranch to include its blob SHA if updating
	var existingFile struct {
		SHA string `json:"sha"`
	}
	_ = b.doJSON(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s/%s/contents/%s?ref=%s", apiBase, owner, repo, p.FilePath, url.QueryEscape(branch)), nil, &existingFile, true)

	// 4. Commit manifest to branch
	putBody := map[string]any{
		"message": fmt.Sprintf("propose(%s): %s [%s]", p.Namespace, p.Title, p.ID),
		"content": base64.StdEncoding.EncodeToString([]byte(p.ProposedManifest)),
		"branch":  branch,
	}
	if existingFile.SHA != "" {
		putBody["sha"] = existingFile.SHA
	}
	var commitResp struct {
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	if err := b.doJSON(ctx, http.MethodPut, fmt.Sprintf("%s/repos/%s/%s/contents/%s", apiBase, owner, repo, p.FilePath), putBody, &commitResp, true); err != nil {
		return nil, fmt.Errorf("github commit manifest: %w", err)
	}

	// 5. Open Pull Request
	prReq := map[string]any{
		"title": fmt.Sprintf("[OpenCube] %s", p.Title),
		"head":  branch,
		"base":  baseBranch,
		"body":  prBodyMarkdown(p),
	}
	var prResp struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
	}
	if err := b.doJSON(ctx, http.MethodPost, fmt.Sprintf("%s/repos/%s/%s/pulls", apiBase, owner, repo), prReq, &prResp, true); err != nil {
		return nil, fmt.Errorf("github create pull request: %w", err)
	}

	return &PRResult{
		Branch:    branch,
		CommitSHA: commitResp.Commit.SHA,
		PRNumber:  prResp.Number,
		PRURL:     prResp.HTMLURL,
	}, nil
}

func (b *Bridge) mergeGitHubPR(ctx context.Context, binding *domain.GitBinding, p *domain.Proposal, approvedBy string) (string, error) {
	owner, repo := parseOwnerRepo(binding)
	apiBase := strings.TrimRight(b.cfg.GitHubAPIBase, "/")
	body := map[string]any{
		"commit_title":   fmt.Sprintf("Merge OpenCube proposal %s (%s)", p.ID, p.Title),
		"commit_message": fmt.Sprintf("Approved-By: %s", approvedBy),
		"merge_method":   "merge",
	}
	var resp struct {
		SHA string `json:"sha"`
	}
	if err := b.doJSON(ctx, http.MethodPut, fmt.Sprintf("%s/repos/%s/%s/pulls/%d/merge", apiBase, owner, repo, p.PRNumber), body, &resp, true); err != nil {
		return "", err
	}
	return resp.SHA, nil
}

func (b *Bridge) closeGitHubPR(ctx context.Context, binding *domain.GitBinding, p *domain.Proposal) error {
	owner, repo := parseOwnerRepo(binding)
	apiBase := strings.TrimRight(b.cfg.GitHubAPIBase, "/")
	return b.doJSON(ctx, http.MethodPatch, fmt.Sprintf("%s/repos/%s/%s/pulls/%d", apiBase, owner, repo, p.PRNumber), map[string]any{"state": "closed"}, nil, true)
}

// --- GitLab REST API v4 Provider ---

func (b *Bridge) openGitLabMR(ctx context.Context, binding *domain.GitBinding, p *domain.Proposal) (*PRResult, error) {
	proj := url.PathEscape(parseGitLabProject(binding))
	apiBase := strings.TrimRight(b.cfg.GitLabAPIBase, "/")
	baseBranch := binding.BaseBranch
	if baseBranch == "" {
		baseBranch = "main"
	}
	branch := fmt.Sprintf("opencube/propose/%s", p.ID)

	action := "create"
	if _, exists := b.ReadManifest(ctx, binding, p.FilePath); exists {
		action = "update"
	}
	commitBody := map[string]any{
		"branch":         branch,
		"start_branch":   baseBranch,
		"commit_message": fmt.Sprintf("propose(%s): %s [%s]", p.Namespace, p.Title, p.ID),
		"actions": []map[string]any{{
			"action":    action,
			"file_path": p.FilePath,
			"content":   p.ProposedManifest,
		}},
	}
	var commitResp struct {
		ID string `json:"id"`
	}
	if err := b.doJSON(ctx, http.MethodPost, fmt.Sprintf("%s/projects/%s/repository/commits", apiBase, proj), commitBody, &commitResp, false); err != nil {
		return nil, fmt.Errorf("gitlab commit: %w", err)
	}

	mrBody := map[string]any{
		"source_branch": branch,
		"target_branch": baseBranch,
		"title":         fmt.Sprintf("[OpenCube] %s", p.Title),
		"description":   prBodyMarkdown(p),
	}
	var mrResp struct {
		IID    int    `json:"iid"`
		WebURL string `json:"web_url"`
	}
	if err := b.doJSON(ctx, http.MethodPost, fmt.Sprintf("%s/projects/%s/merge_requests", apiBase, proj), mrBody, &mrResp, false); err != nil {
		return nil, fmt.Errorf("gitlab create MR: %w", err)
	}
	return &PRResult{
		Branch:    branch,
		CommitSHA: commitResp.ID,
		PRNumber:  mrResp.IID,
		PRURL:     mrResp.WebURL,
	}, nil
}

func (b *Bridge) mergeGitLabMR(ctx context.Context, binding *domain.GitBinding, p *domain.Proposal, approvedBy string) (string, error) {
	proj := url.PathEscape(parseGitLabProject(binding))
	apiBase := strings.TrimRight(b.cfg.GitLabAPIBase, "/")
	var resp struct {
		SHA string `json:"sha"`
	}
	err := b.doJSON(ctx, http.MethodPut, fmt.Sprintf("%s/projects/%s/merge_requests/%d/merge", apiBase, proj, p.PRNumber), map[string]any{
		"merge_commit_message": fmt.Sprintf("Merge OpenCube proposal %s (Approved-By: %s)", p.ID, approvedBy),
	}, &resp, false)
	return resp.SHA, err
}

func (b *Bridge) closeGitLabMR(ctx context.Context, binding *domain.GitBinding, p *domain.Proposal) error {
	proj := url.PathEscape(parseGitLabProject(binding))
	apiBase := strings.TrimRight(b.cfg.GitLabAPIBase, "/")
	return b.doJSON(ctx, http.MethodPut, fmt.Sprintf("%s/projects/%s/merge_requests/%d", apiBase, proj, p.PRNumber), map[string]any{"state_event": "close"}, nil, false)
}

func (b *Bridge) doJSON(ctx context.Context, method, fullURL string, reqBody any, respBody any, isGitHub bool) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if isGitHub {
		b.setGitHubHeaders(req)
	} else {
		b.setGitLabHeaders(req)
	}
	resp, err := b.cfg.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("http %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if respBody != nil {
		return json.NewDecoder(resp.Body).Decode(respBody)
	}
	return nil
}

func (b *Bridge) setGitHubHeaders(req *http.Request) {
	req.Header.Set("Accept", "application/vnd.github+json")
	if b.cfg.GitHubToken != "" {
		req.Header.Set("Authorization", "Bearer "+b.cfg.GitHubToken)
	}
}

func (b *Bridge) setGitLabHeaders(req *http.Request) {
	if b.cfg.GitLabToken != "" {
		req.Header.Set("PRIVATE-TOKEN", b.cfg.GitLabToken)
	}
}

func parseOwnerRepo(binding *domain.GitBinding) (string, string) {
	if binding.RepoOwner != "" && binding.RepoName != "" {
		return binding.RepoOwner, binding.RepoName
	}
	u := strings.TrimSuffix(strings.TrimSpace(binding.RepoURL), ".git")
	if parsed, err := url.Parse(u); err == nil && parsed.Path != "" {
		parts := strings.Split(strings.Trim(parsed.Path, "/"), "/")
		if len(parts) >= 2 {
			return parts[len(parts)-2], parts[len(parts)-1]
		}
	}
	return "", ""
}

func parseGitLabProject(binding *domain.GitBinding) string {
	if binding.RepoOwner != "" && binding.RepoName != "" {
		return binding.RepoOwner + "/" + binding.RepoName
	}
	u := strings.TrimSuffix(strings.TrimSpace(binding.RepoURL), ".git")
	if parsed, err := url.Parse(u); err == nil && parsed.Path != "" {
		return strings.Trim(parsed.Path, "/")
	}
	return ""
}
