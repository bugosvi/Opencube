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

type RevertResult struct {
	RevertCommitSHA string `json:"revert_commit_sha"`
	RevertBranch    string `json:"revert_branch,omitempty"`
	RevertPRURL     string `json:"revert_pr_url,omitempty"`
}

type CommitInfo struct {
	SHA     string `json:"sha"`
	Author  string `json:"author"`
	Date    string `json:"date"`
	Message string `json:"message"`
}

type Config struct {
	GitHubAPIBase string // default https://api.github.com
	GitHubToken   string
	GitLabAPIBase string // default https://gitlab.com/api/v4
	GitLabToken   string
	LocalReposDir string // base directory when local_path is relative/auto
	HTTPClient    *http.Client
}

const (
	maxClusterManifestFiles     = 64
	maxClusterManifestBlobBytes = 256 << 10 // 256 KiB per manifest file
	maxLsTreeBytes              = 4 << 20   // 4 MiB cap on ls-tree output
)

type Bridge struct {
	cfg     Config
	localMu sync.RWMutex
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

func (b *Bridge) HasGitHubToken() bool {
	return b != nil && strings.TrimSpace(b.cfg.GitHubToken) != ""
}

func (b *Bridge) HasGitLabToken() bool {
	return b != nil && strings.TrimSpace(b.cfg.GitLabToken) != ""
}

func enforceBindingBoundary(binding *domain.GitBinding, proposal *domain.Proposal) error {
	if binding == nil {
		return errors.New("missing git binding for cluster")
	}
	if proposal.ClusterID == "" || binding.ClusterID != proposal.ClusterID {
		return fmt.Errorf("git bridge boundary violation: proposal cluster %q does not match git binding cluster %q", proposal.ClusterID, binding.ClusterID)
	}
	if proposal.Effect != domain.PolicyEffectPropose && proposal.Effect != domain.PolicyEffectAutoGit {
		return fmt.Errorf("git bridge boundary: only 'propose' or 'auto-git' effect may open PRs (got %q)", proposal.Effect)
	}
	if err := domain.ValidateRelativePath(proposal.FilePath); err != nil {
		return fmt.Errorf("invalid proposal file_path: %w", err)
	}
	baseBranch := binding.BaseBranch
	if baseBranch == "" {
		baseBranch = "main"
	}
	if err := domain.ValidateGitBranchName(baseBranch); err != nil {
		return fmt.Errorf("invalid git base_branch: %w", err)
	}
	return nil
}

func (b *Bridge) ReadManifest(ctx context.Context, binding *domain.GitBinding, relPath string) (string, bool) {
	if binding == nil {
		return "", false
	}
	if err := domain.ValidateRelativePath(relPath); err != nil {
		return "", false
	}
	baseBranch := binding.BaseBranch
	if baseBranch == "" {
		baseBranch = "main"
	}
	if err := domain.ValidateGitBranchName(baseBranch); err != nil {
		return "", false
	}
	switch binding.Provider {
	case domain.GitProviderLocal:
		b.localMu.RLock()
		defer b.localMu.RUnlock()
		repoPath, err := b.resolveLocalPath(binding)
		if err != nil {
			return "", false
		}
		out, err := runGit(ctx, repoPath, "show", fmt.Sprintf("%s:%s", baseBranch, relPath))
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
			strings.TrimRight(b.cfg.GitHubAPIBase, "/"), url.PathEscape(owner), url.PathEscape(repo), escapeGitPath(relPath), url.QueryEscape(baseBranch))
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
		if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&payload); err != nil {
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
			url.QueryEscape(baseBranch),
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
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if err != nil {
			return "", false
		}
		return string(body), true
	default:
		return "", false
	}
}

// ListClusterManifests reads committed YAML manifests under binding.ManifestRoot on binding.BaseBranch
// for local GitOps repositories without touching any live working tree.
func (b *Bridge) ListClusterManifests(ctx context.Context, binding *domain.GitBinding) map[string]string {
	out := make(map[string]string)
	if b == nil || binding == nil || binding.Provider != domain.GitProviderLocal {
		return out
	}
	baseBranch := strings.TrimSpace(binding.BaseBranch)
	if baseBranch == "" {
		baseBranch = "main"
	}
	if err := domain.ValidateGitBranchName(baseBranch); err != nil {
		return out
	}
	manifestRoot := strings.TrimSpace(binding.ManifestRoot)
	if manifestRoot == "" {
		manifestRoot = "workloads"
	}
	if err := domain.ValidateRelativePath(manifestRoot); err != nil {
		return out
	}
	cleanRoot := strings.Trim(strings.TrimSuffix(manifestRoot, "/"), "/")

	b.localMu.RLock()
	defer b.localMu.RUnlock()

	repoPath, err := b.resolveLocalPath(binding)
	if err != nil {
		return out
	}
	if gitInfo, err := os.Lstat(filepath.Join(repoPath, ".git")); err != nil || gitInfo.Mode()&os.ModeSymlink != 0 {
		return out
	}
	lsBytes, ok := runGitLimited(ctx, repoPath, maxLsTreeBytes, "ls-tree", "-r", "-z", baseBranch, "--", cleanRoot)
	if !ok {
		return out
	}
	count := 0
	for _, rawEntry := range bytes.Split(lsBytes, []byte{0}) {
		if len(rawEntry) == 0 {
			continue
		}
		tabIdx := bytes.IndexByte(rawEntry, '\t')
		if tabIdx <= 0 || tabIdx >= len(rawEntry)-1 {
			continue
		}
		metaFields := strings.Fields(string(rawEntry[:tabIdx]))
		if len(metaFields) != 3 {
			continue
		}
		mode, objType, sha := metaFields[0], metaFields[1], metaFields[2]
		if (mode != "100644" && mode != "100755") || objType != "blob" || !isGitObjectSHA(sha) {
			continue
		}
		p := string(rawEntry[tabIdx+1:])
		if p != cleanRoot && !strings.HasPrefix(p, cleanRoot+"/") {
			continue
		}
		if !strings.HasSuffix(p, ".yaml") && !strings.HasSuffix(p, ".yml") {
			continue
		}
		if err := domain.ValidateRelativePath(p); err != nil {
			continue
		}
		blobBytes, ok := runGitLimited(ctx, repoPath, maxClusterManifestBlobBytes, "cat-file", "blob", sha)
		if !ok {
			continue
		}
		rawYAML := string(blobBytes)
		if strings.TrimSpace(rawYAML) == "" {
			continue
		}
		out[p] = rawYAML
		count++
		if count >= maxClusterManifestFiles {
			break
		}
	}
	return out
}

func isGitObjectSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

func runGitLimited(ctx context.Context, dir string, maxBytes int64, args ...string) ([]byte, bool) {
	cmdCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, "git", args...)
	cmd.Dir = dir
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, false
	}
	if err := cmd.Start(); err != nil {
		return nil, false
	}
	data, readErr := io.ReadAll(io.LimitReader(stdout, maxBytes+1))
	if int64(len(data)) > maxBytes {
		cancel()
		_ = cmd.Wait()
		return nil, false
	}
	waitErr := cmd.Wait()
	if readErr != nil || waitErr != nil {
		return nil, false
	}
	return data, true
}

func (b *Bridge) OpenProposalPR(ctx context.Context, binding *domain.GitBinding, proposal *domain.Proposal) (*PRResult, error) {
	if err := enforceBindingBoundary(binding, proposal); err != nil {
		return nil, err
	}
	if err := ValidateManifestDryRunForLayout(InferLayoutFromPath(proposal.FilePath), proposal.FilePath, proposal.ProposedManifest); err != nil {
		return nil, fmt.Errorf("pre-PR manifest dry-run failed: %w", err)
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
		return "", errors.New("approver or guardrails auto-git identity is required")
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

func isValidCommitRefSHA(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 7 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

// RevertProposalMerge reverts a merged proposal commit on the cluster's GitOps base branch.
// For local repositories, merge commits (2+ parents) are reverted with `git revert -m 1 --no-edit <sha>`
// and single-parent commits with `git revert --no-edit <sha>`.
func (b *Bridge) RevertProposalMerge(ctx context.Context, binding *domain.GitBinding, mergeCommitSHA, reason string) (*RevertResult, error) {
	if binding == nil {
		return nil, errors.New("missing git binding for revert")
	}
	sha := strings.TrimSpace(mergeCommitSHA)
	if !isValidCommitRefSHA(sha) {
		return nil, fmt.Errorf("invalid merge commit SHA %q", mergeCommitSHA)
	}
	baseBranch := strings.TrimSpace(binding.BaseBranch)
	if baseBranch == "" {
		baseBranch = "main"
	}
	if err := domain.ValidateGitBranchName(baseBranch); err != nil {
		return nil, fmt.Errorf("invalid git base_branch: %w", err)
	}

	switch binding.Provider {
	case domain.GitProviderLocal:
		return b.revertLocalMerge(ctx, binding, baseBranch, sha, reason)
	case domain.GitProviderGitHub:
		return b.revertGitHubMerge(ctx, binding, baseBranch, sha, reason)
	case domain.GitProviderGitLab:
		return b.revertGitLabMerge(ctx, binding, baseBranch, sha, reason)
	default:
		return nil, fmt.Errorf("unsupported git provider %q", binding.Provider)
	}
}

func (b *Bridge) revertLocalMerge(ctx context.Context, binding *domain.GitBinding, baseBranch, sha, reason string) (*RevertResult, error) {
	b.localMu.Lock()
	defer b.localMu.Unlock()

	repoPath, err := b.resolveLocalPath(binding)
	if err != nil {
		return nil, err
	}
	if _, err := runGit(ctx, repoPath, "checkout", baseBranch); err != nil {
		return nil, err
	}

	parentsOut, err := runGit(ctx, repoPath, "rev-list", "--parents", "-n", "1", sha)
	if err != nil {
		return nil, fmt.Errorf("inspect commit parents for %s: %w", sha, err)
	}
	parentFields := strings.Fields(strings.TrimSpace(parentsOut))
	if len(parentFields) < 2 {
		return nil, fmt.Errorf("cannot revert root commit %s without parent", sha)
	}

	revertArgs := []string{"-c", "user.name=OpenCube Git Bridge", "-c", "user.email=gitbridge@opencube.io", "revert"}
	if len(parentFields) >= 3 {
		revertArgs = append(revertArgs, "-m", "1")
	}
	revertArgs = append(revertArgs, "--no-edit", sha)

	if _, err := runGit(ctx, repoPath, revertArgs...); err != nil {
		_, _ = runGit(ctx, repoPath, "revert", "--abort")
		return nil, fmt.Errorf("git revert %s: %w", sha, err)
	}

	headOut, err := runGit(ctx, repoPath, "rev-parse", "HEAD")
	if err != nil {
		return nil, err
	}
	revSHA := strings.TrimSpace(headOut)
	repoLink := strings.TrimRight(binding.RepoURL, "/")
	if repoLink == "" {
		repoLink = "https://git.opencube.local/" + binding.ClusterID
	}
	return &RevertResult{
		RevertCommitSHA: revSHA,
		RevertBranch:    baseBranch,
		RevertPRURL:     fmt.Sprintf("%s/commit/%s", repoLink, revSHA),
	}, nil
}

func (b *Bridge) revertGitHubMerge(ctx context.Context, binding *domain.GitBinding, baseBranch, sha, reason string) (*RevertResult, error) {
	owner, repo := parseOwnerRepo(binding)
	if owner == "" || repo == "" {
		return nil, fmt.Errorf("cannot parse GitHub owner/repo from %q", binding.RepoURL)
	}
	apiBase := strings.TrimRight(b.cfg.GitHubAPIBase, "/")

	var commitResp struct {
		Parents []struct {
			SHA string `json:"sha"`
		} `json:"parents"`
		Files []struct {
			Filename         string `json:"filename"`
			Status           string `json:"status"`
			SHA              string `json:"sha"`
			PreviousFilename string `json:"previous_filename"`
		} `json:"files"`
	}
	if err := b.doJSON(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s/%s/commits/%s", apiBase, url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(sha)), nil, &commitResp, true); err != nil {
		return nil, fmt.Errorf("github get commit %s: %w", sha, err)
	}
	if len(commitResp.Parents) == 0 {
		return nil, fmt.Errorf("github commit %s has no parent to revert to", sha)
	}
	if len(commitResp.Files) == 0 {
		return nil, fmt.Errorf("github commit %s has no modified files to revert", sha)
	}
	parentSHA := commitResp.Parents[0].SHA

	var baseRef struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := b.doJSON(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s/%s/git/ref/heads/%s", apiBase, url.PathEscape(owner), url.PathEscape(repo), escapeGitPath(baseBranch)), nil, &baseRef, true); err != nil {
		return nil, fmt.Errorf("github get base ref: %w", err)
	}

	var baseCommit struct {
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	}
	if err := b.doJSON(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s/%s/git/commits/%s", apiBase, url.PathEscape(owner), url.PathEscape(repo), url.PathEscape(baseRef.Object.SHA)), nil, &baseCommit, true); err != nil {
		return nil, fmt.Errorf("github get base commit %s: %w", baseRef.Object.SHA, err)
	}

	// Build a surgical tree on top of the current base_tree touching ONLY files modified by sha.
	// If any touched file was modified again on baseBranch after sha, abort cleanly instead of
	// overwriting unrelated changes.
	treeEntries := make([]map[string]any, 0, len(commitResp.Files))
	for _, f := range commitResp.Files {
		filePath := strings.TrimSpace(f.Filename)
		if filePath == "" {
			continue
		}
		if baseRef.Object.SHA != sha && f.Status != "removed" {
			var curContent struct {
				SHA string `json:"sha"`
			}
			if err := b.doJSON(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s/%s/contents/%s?ref=%s", apiBase, url.PathEscape(owner), url.PathEscape(repo), escapeGitPath(filePath), url.QueryEscape(baseRef.Object.SHA)), nil, &curContent, true); err != nil {
				return nil, fmt.Errorf("github verify current file %s on %s: %w", filePath, baseBranch, err)
			}
			if f.SHA != "" && curContent.SHA != "" && curContent.SHA != f.SHA {
				return nil, fmt.Errorf("rollback conflict: %s was modified on %s after commit %s", filePath, baseBranch, sha)
			}
		}

		if f.Status == "added" {
			treeEntries = append(treeEntries, map[string]any{
				"path": filePath,
				"mode": "100644",
				"type": "blob",
				"sha":  nil,
			})
			continue
		}

		restorePath := filePath
		if f.Status == "renamed" && strings.TrimSpace(f.PreviousFilename) != "" {
			// Remove the new name and restore the previous name from parentSHA.
			treeEntries = append(treeEntries, map[string]any{
				"path": filePath,
				"mode": "100644",
				"type": "blob",
				"sha":  nil,
			})
			restorePath = strings.TrimSpace(f.PreviousFilename)
		}

		var parentContent struct {
			SHA string `json:"sha"`
		}
		if err := b.doJSON(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s/%s/contents/%s?ref=%s", apiBase, url.PathEscape(owner), url.PathEscape(repo), escapeGitPath(restorePath), url.QueryEscape(parentSHA)), nil, &parentContent, true); err != nil {
			return nil, fmt.Errorf("github get parent blob for %s at %s: %w", restorePath, parentSHA, err)
		}
		treeEntries = append(treeEntries, map[string]any{
			"path": restorePath,
			"mode": "100644",
			"type": "blob",
			"sha":  parentContent.SHA,
		})
	}
	if len(treeEntries) == 0 {
		return nil, fmt.Errorf("github commit %s produced no revertible tree entries", sha)
	}

	var newTree struct {
		SHA string `json:"sha"`
	}
	if err := b.doJSON(ctx, http.MethodPost, fmt.Sprintf("%s/repos/%s/%s/git/trees", apiBase, url.PathEscape(owner), url.PathEscape(repo)), map[string]any{
		"base_tree": baseCommit.Tree.SHA,
		"tree":      treeEntries,
	}, &newTree, true); err != nil {
		return nil, fmt.Errorf("github create surgical revert tree: %w", err)
	}

	short := sha
	if len(short) > 8 {
		short = short[:8]
	}
	msg := fmt.Sprintf("Revert %s", short)
	if strings.TrimSpace(reason) != "" {
		msg += "\n\nReason: " + strings.TrimSpace(reason)
	}
	var createdCommit struct {
		SHA string `json:"sha"`
	}
	if err := b.doJSON(ctx, http.MethodPost, fmt.Sprintf("%s/repos/%s/%s/git/commits", apiBase, url.PathEscape(owner), url.PathEscape(repo)), map[string]any{
		"message": msg,
		"tree":    newTree.SHA,
		"parents": []string{baseRef.Object.SHA},
	}, &createdCommit, true); err != nil {
		return nil, fmt.Errorf("github create revert commit: %w", err)
	}

	rollbackBranch := fmt.Sprintf("opencube/rollback/%s-%d", short, time.Now().UTC().UnixNano())
	if err := b.doJSON(ctx, http.MethodPost, fmt.Sprintf("%s/repos/%s/%s/git/refs", apiBase, url.PathEscape(owner), url.PathEscape(repo)), map[string]any{
		"ref": "refs/heads/" + rollbackBranch,
		"sha": createdCommit.SHA,
	}, nil, true); err != nil {
		return nil, fmt.Errorf("github create rollback branch: %w", err)
	}
	cleanupBranch := func() {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = b.doJSON(cleanCtx, http.MethodDelete, fmt.Sprintf("%s/repos/%s/%s/git/refs/heads/%s", apiBase, url.PathEscape(owner), url.PathEscape(repo), escapeGitPath(rollbackBranch)), nil, nil, true)
	}

	var prResp struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
	}
	if err := b.doJSON(ctx, http.MethodPost, fmt.Sprintf("%s/repos/%s/%s/pulls", apiBase, url.PathEscape(owner), url.PathEscape(repo)), map[string]any{
		"title": fmt.Sprintf("[OpenCube Rollback] Revert %s", short),
		"head":  rollbackBranch,
		"base":  baseBranch,
		"body":  msg,
	}, &prResp, true); err != nil {
		cleanupBranch()
		return nil, fmt.Errorf("github create rollback PR: %w", err)
	}

	var mergeResp struct {
		SHA string `json:"sha"`
	}
	if err := b.doJSON(ctx, http.MethodPut, fmt.Sprintf("%s/repos/%s/%s/pulls/%d/merge", apiBase, url.PathEscape(owner), url.PathEscape(repo), prResp.Number), map[string]any{
		"commit_title": fmt.Sprintf("Revert %s", short),
		"merge_method": "merge",
	}, &mergeResp, true); err != nil {
		cleanupBranch()
		return nil, fmt.Errorf("github merge rollback PR: %w", err)
	}
	finalSHA := mergeResp.SHA
	if finalSHA == "" {
		finalSHA = createdCommit.SHA
	}
	return &RevertResult{
		RevertCommitSHA: finalSHA,
		RevertBranch:    rollbackBranch,
		RevertPRURL:     prResp.HTMLURL,
	}, nil
}

func (b *Bridge) revertGitLabMerge(ctx context.Context, binding *domain.GitBinding, baseBranch, sha, _ string) (*RevertResult, error) {
	rawProj := parseGitLabProject(binding)
	if rawProj == "" {
		return nil, fmt.Errorf("cannot parse GitLab project from %q", binding.RepoURL)
	}
	proj := url.PathEscape(rawProj)
	apiBase := strings.TrimRight(b.cfg.GitLabAPIBase, "/")
	var resp struct {
		ID     string `json:"id"`
		WebURL string `json:"web_url"`
	}
	if err := b.doJSON(ctx, http.MethodPost, fmt.Sprintf("%s/projects/%s/repository/commits/%s/revert", apiBase, proj, url.PathEscape(sha)), map[string]any{
		"branch": baseBranch,
	}, &resp, false); err != nil {
		return nil, fmt.Errorf("gitlab revert commit %s: %w", sha, err)
	}
	return &RevertResult{
		RevertCommitSHA: resp.ID,
		RevertBranch:    baseBranch,
		RevertPRURL:     resp.WebURL,
	}, nil
}

// RecentCommits returns the most recent commits on binding.BaseBranch for read-only RCA tooling.
func (b *Bridge) RecentCommits(ctx context.Context, binding *domain.GitBinding, limit int) ([]CommitInfo, error) {
	if b == nil || binding == nil {
		return nil, errors.New("missing git binding")
	}
	if limit <= 0 {
		limit = 5
	}
	if limit > 20 {
		limit = 20
	}
	baseBranch := strings.TrimSpace(binding.BaseBranch)
	if baseBranch == "" {
		baseBranch = "main"
	}
	if err := domain.ValidateGitBranchName(baseBranch); err != nil {
		return nil, fmt.Errorf("invalid base branch: %w", err)
	}

	switch binding.Provider {
	case domain.GitProviderLocal:
		b.localMu.RLock()
		defer b.localMu.RUnlock()
		repoPath, err := b.resolveLocalPath(binding)
		if err != nil {
			return nil, err
		}
		out, err := runGit(ctx, repoPath, "log", fmt.Sprintf("-n%d", limit), "--format=%H%x1f%an%x1f%aI%x1f%s", baseBranch)
		if err != nil {
			return nil, err
		}
		var commits []CommitInfo
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			parts := strings.SplitN(line, "\x1f", 4)
			if len(parts) < 4 {
				continue
			}
			commits = append(commits, CommitInfo{
				SHA:     parts[0],
				Author:  parts[1],
				Date:    parts[2],
				Message: parts[3],
			})
		}
		return commits, nil

	case domain.GitProviderGitHub:
		owner, repo := parseOwnerRepo(binding)
		if owner == "" || repo == "" {
			return nil, fmt.Errorf("cannot parse GitHub owner/repo from %q", binding.RepoURL)
		}
		apiBase := strings.TrimRight(b.cfg.GitHubAPIBase, "/")
		var ghCommits []struct {
			SHA    string `json:"sha"`
			Commit struct {
				Message string `json:"message"`
				Author  struct {
					Name string `json:"name"`
					Date string `json:"date"`
				} `json:"author"`
			} `json:"commit"`
		}
		u := fmt.Sprintf("%s/repos/%s/%s/commits?sha=%s&per_page=%d", apiBase, url.PathEscape(owner), url.PathEscape(repo), url.QueryEscape(baseBranch), limit)
		if err := b.doJSON(ctx, http.MethodGet, u, nil, &ghCommits, true); err != nil {
			return nil, err
		}
		out := make([]CommitInfo, 0, len(ghCommits))
		for _, c := range ghCommits {
			firstLine := strings.SplitN(c.Commit.Message, "\n", 2)[0]
			out = append(out, CommitInfo{
				SHA:     c.SHA,
				Author:  c.Commit.Author.Name,
				Date:    c.Commit.Author.Date,
				Message: firstLine,
			})
		}
		return out, nil

	case domain.GitProviderGitLab:
		rawProj := parseGitLabProject(binding)
		if rawProj == "" {
			return nil, fmt.Errorf("cannot parse GitLab project from %q", binding.RepoURL)
		}
		proj := url.PathEscape(rawProj)
		apiBase := strings.TrimRight(b.cfg.GitLabAPIBase, "/")
		var glCommits []struct {
			ID         string `json:"id"`
			AuthorName string `json:"author_name"`
			CreatedAt  string `json:"created_at"`
			Title      string `json:"title"`
		}
		u := fmt.Sprintf("%s/projects/%s/repository/commits?ref_name=%s&per_page=%d", apiBase, proj, url.QueryEscape(baseBranch), limit)
		if err := b.doJSON(ctx, http.MethodGet, u, nil, &glCommits, false); err != nil {
			return nil, err
		}
		out := make([]CommitInfo, 0, len(glCommits))
		for _, c := range glCommits {
			out = append(out, CommitInfo{
				SHA:     c.ID,
				Author:  c.AuthorName,
				Date:    c.CreatedAt,
				Message: c.Title,
			})
		}
		return out, nil

	default:
		return nil, fmt.Errorf("unsupported git provider %q", binding.Provider)
	}
}

func prBodyMarkdown(p *domain.Proposal) string {
	extra := ""
	if p.Confidence > 0 {
		extra += fmt.Sprintf("- **Confidence:** %.2f\n", p.Confidence)
	}
	if strings.TrimSpace(p.RCASummary) != "" {
		extra += fmt.Sprintf("\n### Root-Cause Analysis Summary\n%s\n", p.RCASummary)
	}
	return fmt.Sprintf(`## OpenCube Safe Remediation Proposal (%s)

- **Cluster:** %s
- **Workload:** %s/%s (namespace: %s)
- **Rule:** %s (%s)
- **Severity:** %s
- **Guardrail Policy:** %s (%s) — effect: %s
- **Required Reviewers:** %d
- **Initiating Actor:** %s
%s
### Rationale
%s
`, p.ID, p.ClusterID, p.ResourceKind, p.ResourceName, p.Namespace, p.RuleID, p.Action, p.Severity, p.PolicyName, p.PolicyID, p.Effect, p.RequiredReviewers, p.ActorID, extra, p.Rationale)
}

// --- Local Git Repository Provider (real git branches, commits, and merges) ---

func validateClusterIDPathSegment(clusterID string) error {
	if clusterID == "" || clusterID == "." || clusterID == ".." {
		return fmt.Errorf("invalid cluster_id %q", clusterID)
	}
	if strings.ContainsAny(clusterID, "/\\") {
		return fmt.Errorf("invalid cluster_id %q: contains path separator", clusterID)
	}
	for _, r := range clusterID {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("invalid cluster_id %q: contains control character", clusterID)
		}
	}
	return nil
}

func evalSymlinksOrAncestor(absPath string) (string, error) {
	resolved, err := filepath.EvalSymlinks(absPath)
	if err == nil {
		return resolved, nil
	}
	if !os.IsNotExist(err) {
		return "", err
	}
	cur := absPath
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return absPath, nil
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
		if resolvedParent, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{resolvedParent}, tail...)
			return filepath.Join(parts...), nil
		} else if !os.IsNotExist(err) {
			return "", err
		}
	}
}

func (b *Bridge) resolveLocalPath(binding *domain.GitBinding) (string, error) {
	if err := validateClusterIDPathSegment(binding.ClusterID); err != nil {
		return "", err
	}
	base := b.cfg.LocalReposDir
	if base == "" {
		base = filepath.Join(os.TempDir(), "opencube-gitops-repos")
	}
	absBase, err := filepath.Abs(filepath.Clean(base))
	if err != nil {
		return "", fmt.Errorf("resolve local repos base dir: %w", err)
	}
	resolvedBase, err := evalSymlinksOrAncestor(absBase)
	if err != nil {
		return "", fmt.Errorf("resolve symlinks for local repos base dir: %w", err)
	}
	repoPath, err := filepath.Abs(filepath.Clean(filepath.Join(resolvedBase, binding.ClusterID)))
	if err != nil {
		return "", fmt.Errorf("resolve local repo path: %w", err)
	}
	rel, err := filepath.Rel(resolvedBase, repoPath)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("local repo path for cluster %q escapes base directory", binding.ClusterID)
	}
	fi, lstatErr := os.Lstat(repoPath)
	if lstatErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("local repo path for cluster %q must not be a symlink", binding.ClusterID)
		}
		evalRepo, err := filepath.EvalSymlinks(repoPath)
		if err != nil {
			return "", fmt.Errorf("resolve symlinks for local repo path: %w", err)
		}
		relEval, err := filepath.Rel(resolvedBase, evalRepo)
		if err != nil || relEval == "." || relEval == ".." || strings.HasPrefix(relEval, ".."+string(filepath.Separator)) || filepath.IsAbs(relEval) {
			return "", fmt.Errorf("resolved local repo path for cluster %q escapes base directory", binding.ClusterID)
		}
		repoPath = evalRepo
	} else if !os.IsNotExist(lstatErr) {
		return "", fmt.Errorf("stat local repo path: %w", lstatErr)
	}
	return repoPath, nil
}

// LocalRepoPath returns the confined local GitOps repository directory for a cluster binding.
func (b *Bridge) LocalRepoPath(binding *domain.GitBinding) (string, error) {
	return b.resolveLocalPath(binding)
}

func (b *Bridge) EnsureLocalRepo(ctx context.Context, binding *domain.GitBinding) (string, error) {
	b.localMu.Lock()
	defer b.localMu.Unlock()

	repoPath, err := b.resolveLocalPath(binding)
	if err != nil {
		return "", err
	}
	baseBranch := binding.BaseBranch
	if baseBranch == "" {
		baseBranch = "main"
	}
	if err := domain.ValidateGitBranchName(baseBranch); err != nil {
		return "", fmt.Errorf("invalid base branch: %w", err)
	}
	if _, err := os.Stat(filepath.Join(repoPath, ".git")); err == nil {
		return repoPath, nil
	}
	if err := os.MkdirAll(repoPath, 0o755); err != nil {
		return "", err
	}
	if _, err := runGit(ctx, repoPath, "init", "-b", baseBranch); err != nil {
		return "", err
	}
	readmePath := filepath.Join(repoPath, "README.md")
	content := fmt.Sprintf("# GitOps Desired State Repository (%s)\n\nManaged via Argo CD and OpenCube Git Bridge (%s topology).\n", binding.ClusterID, binding.Topology)
	if err := os.WriteFile(readmePath, []byte(content), 0o644); err != nil {
		return "", err
	}
	if _, err := runGit(ctx, repoPath, "add", "--", "README.md"); err != nil {
		return "", err
	}
	if _, err := runGit(ctx, repoPath, "-c", "user.name=OpenCube Bootstrap", "-c", "user.email=gitbridge@opencube.io", "commit", "-m", "chore: bootstrap cluster GitOps repository"); err != nil {
		return "", err
	}
	return repoPath, nil
}

func (b *Bridge) openLocalPR(ctx context.Context, binding *domain.GitBinding, p *domain.Proposal) (*PRResult, error) {
	if err := domain.ValidateRelativePath(p.FilePath); err != nil {
		return nil, fmt.Errorf("invalid proposal file_path: %w", err)
	}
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
	if err := domain.ValidateGitBranchName(baseBranch); err != nil {
		return nil, fmt.Errorf("invalid base branch: %w", err)
	}
	branch := fmt.Sprintf("opencube/propose/%s", p.ID)
	if err := domain.ValidateGitBranchName(branch); err != nil {
		return nil, fmt.Errorf("invalid proposal branch: %w", err)
	}

	cleanRepoPath, err := filepath.Abs(filepath.Clean(repoPath))
	if err != nil {
		return nil, err
	}
	cleanFullFile, err := filepath.Abs(filepath.Clean(filepath.Join(cleanRepoPath, filepath.FromSlash(p.FilePath))))
	if err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(cleanRepoPath, cleanFullFile)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return nil, fmt.Errorf("path traversal rejected: %q escapes repository root", p.FilePath)
	}
	if rel == ".git" || strings.HasPrefix(rel, ".git"+string(filepath.Separator)) {
		return nil, fmt.Errorf("invalid proposal file_path %q: cannot write inside .git", p.FilePath)
	}

	if _, err := runGit(ctx, cleanRepoPath, "checkout", baseBranch); err != nil {
		return nil, err
	}
	if _, err := runGit(ctx, cleanRepoPath, "checkout", "-B", branch); err != nil {
		return nil, err
	}

	succeeded := false
	defer func() {
		if !succeeded {
			_, _ = runGit(ctx, cleanRepoPath, "reset", "--hard")
			_, _ = runGit(ctx, cleanRepoPath, "clean", "-fd")
			_, _ = runGit(ctx, cleanRepoPath, "checkout", baseBranch)
		}
	}()

	if err := os.MkdirAll(filepath.Dir(cleanFullFile), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(cleanFullFile, []byte(p.ProposedManifest), 0o644); err != nil {
		return nil, err
	}
	if _, err := runGit(ctx, cleanRepoPath, "add", "--", p.FilePath); err != nil {
		return nil, err
	}
	commitMsg := fmt.Sprintf("propose(%s): %s\n\nProposal-ID: %s\nPolicy-ID: %s\nActor: %s", p.Namespace, p.Title, p.ID, p.PolicyID, p.ActorID)
	if _, err := runGit(ctx, cleanRepoPath, "-c", "user.name=OpenCube Git Bridge", "-c", "user.email=gitbridge@opencube.io", "commit", "-m", commitMsg); err != nil {
		return nil, err
	}
	shaOut, err := runGit(ctx, cleanRepoPath, "rev-parse", "HEAD")
	if err != nil {
		return nil, err
	}
	sha := strings.TrimSpace(shaOut)

	// Return working tree cleanly to baseBranch so baseBranch remains untouched until human approval!
	if _, err := runGit(ctx, cleanRepoPath, "checkout", baseBranch); err != nil {
		return nil, err
	}
	succeeded = true

	prDir := filepath.Join(cleanRepoPath, ".git", "opencube-prs")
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

	repoPath, err := b.resolveLocalPath(binding)
	if err != nil {
		return "", err
	}
	baseBranch := binding.BaseBranch
	if baseBranch == "" {
		baseBranch = "main"
	}
	if err := domain.ValidateGitBranchName(baseBranch); err != nil {
		return "", fmt.Errorf("invalid base branch: %w", err)
	}
	if err := domain.ValidateGitBranchName(p.GitBranch); err != nil {
		return "", fmt.Errorf("invalid proposal branch: %w", err)
	}
	if _, err := runGit(ctx, repoPath, "checkout", baseBranch); err != nil {
		return "", err
	}
	mergeMsg := fmt.Sprintf("Merge pull request #%d from %s\n\n%s\nApproved-By: %s", p.PRNumber, p.GitBranch, p.Title, approvedBy)
	if _, err := runGit(ctx, repoPath, "-c", "user.name=OpenCube Git Bridge", "-c", "user.email=gitbridge@opencube.io", "merge", "--no-ff", p.GitBranch, "-m", mergeMsg); err != nil {
		_, _ = runGit(ctx, repoPath, "merge", "--abort")
		return "", err
	}
	shaOut, err := runGit(ctx, repoPath, "rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	mergedSHA := strings.TrimSpace(shaOut)
	if p.PRNumber > 0 {
		prDir := filepath.Join(repoPath, ".git", "opencube-prs")
		_ = os.MkdirAll(prDir, 0o755)
		meta, _ := json.MarshalIndent(map[string]any{
			"pr_number":        p.PRNumber,
			"proposal_id":      p.ID,
			"branch":           p.GitBranch,
			"base":             baseBranch,
			"merge_commit_sha": mergedSHA,
			"state":            "merged",
			"approved_by":      approvedBy,
		}, "", "  ")
		_ = os.WriteFile(filepath.Join(prDir, fmt.Sprintf("%d.json", p.PRNumber)), meta, 0o644)
	}
	return mergedSHA, nil
}

func (b *Bridge) closeLocalPR(_ context.Context, binding *domain.GitBinding, p *domain.Proposal, rejectedBy string) error {
	b.localMu.Lock()
	defer b.localMu.Unlock()
	repoPath, err := b.resolveLocalPath(binding)
	if err != nil {
		return err
	}
	prDir := filepath.Join(repoPath, ".git", "opencube-prs")
	_ = os.MkdirAll(prDir, 0o755)
	prFile := filepath.Join(prDir, fmt.Sprintf("%d.json", p.PRNumber))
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
	if err := domain.ValidateGitBranchName(baseBranch); err != nil {
		return nil, fmt.Errorf("invalid base branch: %w", err)
	}
	branch := fmt.Sprintf("opencube/propose/%s", p.ID)
	if err := domain.ValidateGitBranchName(branch); err != nil {
		return nil, fmt.Errorf("invalid proposal branch: %w", err)
	}

	// 1. Resolve base branch SHA
	var refResp struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := b.doJSON(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s/%s/git/ref/heads/%s", apiBase, url.PathEscape(owner), url.PathEscape(repo), escapeGitPath(baseBranch)), nil, &refResp, true); err != nil {
		return nil, fmt.Errorf("github get base branch: %w", err)
	}

	// 2. Create proposal branch
	createRefBody := map[string]any{
		"ref": "refs/heads/" + branch,
		"sha": refResp.Object.SHA,
	}
	if err := b.doJSON(ctx, http.MethodPost, fmt.Sprintf("%s/repos/%s/%s/git/refs", apiBase, url.PathEscape(owner), url.PathEscape(repo)), createRefBody, nil, true); err != nil {
		return nil, fmt.Errorf("github create branch: %w", err)
	}

	// 3. Check if file already exists on branch to include its blob SHA if updating; distinguish 404 from real errors.
	var existingFile struct {
		SHA string `json:"sha"`
	}
	if err := b.doJSON(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s/%s/contents/%s?ref=%s", apiBase, url.PathEscape(owner), url.PathEscape(repo), escapeGitPath(p.FilePath), url.QueryEscape(branch)), nil, &existingFile, true); err != nil {
		var statusErr *httpStatusError
		if !errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusNotFound {
			return nil, fmt.Errorf("github check existing file: %w", err)
		}
	}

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
	if err := b.doJSON(ctx, http.MethodPut, fmt.Sprintf("%s/repos/%s/%s/contents/%s", apiBase, url.PathEscape(owner), url.PathEscape(repo), escapeGitPath(p.FilePath)), putBody, &commitResp, true); err != nil {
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
	if err := b.doJSON(ctx, http.MethodPost, fmt.Sprintf("%s/repos/%s/%s/pulls", apiBase, url.PathEscape(owner), url.PathEscape(repo)), prReq, &prResp, true); err != nil {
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
	if owner == "" || repo == "" {
		return "", fmt.Errorf("cannot parse GitHub owner/repo from %q", binding.RepoURL)
	}
	apiBase := strings.TrimRight(b.cfg.GitHubAPIBase, "/")
	body := map[string]any{
		"commit_title":   fmt.Sprintf("Merge OpenCube proposal %s (%s)", p.ID, p.Title),
		"commit_message": fmt.Sprintf("Approved-By: %s", approvedBy),
		"merge_method":   "merge",
	}
	var resp struct {
		SHA string `json:"sha"`
	}
	if err := b.doJSON(ctx, http.MethodPut, fmt.Sprintf("%s/repos/%s/%s/pulls/%d/merge", apiBase, url.PathEscape(owner), url.PathEscape(repo), p.PRNumber), body, &resp, true); err != nil {
		return "", err
	}
	return resp.SHA, nil
}

func (b *Bridge) closeGitHubPR(ctx context.Context, binding *domain.GitBinding, p *domain.Proposal) error {
	owner, repo := parseOwnerRepo(binding)
	if owner == "" || repo == "" {
		return fmt.Errorf("cannot parse GitHub owner/repo from %q", binding.RepoURL)
	}
	apiBase := strings.TrimRight(b.cfg.GitHubAPIBase, "/")
	return b.doJSON(ctx, http.MethodPatch, fmt.Sprintf("%s/repos/%s/%s/pulls/%d", apiBase, url.PathEscape(owner), url.PathEscape(repo), p.PRNumber), map[string]any{"state": "closed"}, nil, true)
}

// --- GitLab REST API v4 Provider ---

func (b *Bridge) openGitLabMR(ctx context.Context, binding *domain.GitBinding, p *domain.Proposal) (*PRResult, error) {
	rawProj := parseGitLabProject(binding)
	if rawProj == "" {
		return nil, fmt.Errorf("cannot parse GitLab project from %q", binding.RepoURL)
	}
	proj := url.PathEscape(rawProj)
	apiBase := strings.TrimRight(b.cfg.GitLabAPIBase, "/")
	baseBranch := binding.BaseBranch
	if baseBranch == "" {
		baseBranch = "main"
	}
	if err := domain.ValidateGitBranchName(baseBranch); err != nil {
		return nil, fmt.Errorf("invalid base branch: %w", err)
	}
	branch := fmt.Sprintf("opencube/propose/%s", p.ID)
	if err := domain.ValidateGitBranchName(branch); err != nil {
		return nil, fmt.Errorf("invalid proposal branch: %w", err)
	}

	action := "create"
	exists, err := b.gitLabFileExists(ctx, apiBase, proj, p.FilePath, baseBranch)
	if err != nil {
		return nil, fmt.Errorf("gitlab check existing file: %w", err)
	}
	if exists {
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

func (b *Bridge) gitLabFileExists(ctx context.Context, apiBase, escapedProj, relPath, ref string) (bool, error) {
	u := fmt.Sprintf("%s/projects/%s/repository/files/%s?ref=%s",
		apiBase, escapedProj, url.PathEscape(relPath), url.QueryEscape(ref))
	err := b.doJSON(ctx, http.MethodGet, u, nil, nil, false)
	if err == nil {
		return true, nil
	}
	var statusErr *httpStatusError
	if errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusNotFound {
		return false, nil
	}
	return false, err
}

func (b *Bridge) mergeGitLabMR(ctx context.Context, binding *domain.GitBinding, p *domain.Proposal, approvedBy string) (string, error) {
	rawProj := parseGitLabProject(binding)
	if rawProj == "" {
		return "", fmt.Errorf("cannot parse GitLab project from %q", binding.RepoURL)
	}
	proj := url.PathEscape(rawProj)
	apiBase := strings.TrimRight(b.cfg.GitLabAPIBase, "/")
	var resp struct {
		MergeCommitSHA  string `json:"merge_commit_sha"`
		SquashCommitSHA string `json:"squash_commit_sha"`
		SHA             string `json:"sha"`
	}
	err := b.doJSON(ctx, http.MethodPut, fmt.Sprintf("%s/projects/%s/merge_requests/%d/merge", apiBase, proj, p.PRNumber), map[string]any{
		"merge_commit_message": fmt.Sprintf("Merge OpenCube proposal %s (Approved-By: %s)", p.ID, approvedBy),
	}, &resp, false)
	if err != nil {
		return "", err
	}
	sha := resp.MergeCommitSHA
	if sha == "" {
		sha = resp.SquashCommitSHA
	}
	if sha == "" {
		sha = resp.SHA
	}
	return sha, nil
}

func (b *Bridge) closeGitLabMR(ctx context.Context, binding *domain.GitBinding, p *domain.Proposal) error {
	rawProj := parseGitLabProject(binding)
	if rawProj == "" {
		return fmt.Errorf("cannot parse GitLab project from %q", binding.RepoURL)
	}
	proj := url.PathEscape(rawProj)
	apiBase := strings.TrimRight(b.cfg.GitLabAPIBase, "/")
	return b.doJSON(ctx, http.MethodPut, fmt.Sprintf("%s/projects/%s/merge_requests/%d", apiBase, proj, p.PRNumber), map[string]any{"state_event": "close"}, nil, false)
}

type httpStatusError struct {
	StatusCode int
	Message    string
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("http %d: %s", e.StatusCode, e.Message)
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
		return &httpStatusError{StatusCode: resp.StatusCode, Message: strings.TrimSpace(string(msg))}
	}
	if respBody != nil {
		return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(respBody)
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

func escapeGitPath(relPath string) string {
	parts := strings.Split(relPath, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

func extractRepoPath(rawURL string) string {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return ""
	}
	if strings.Contains(u, "://") {
		parsed, err := url.Parse(u)
		if err != nil || parsed.Path == "" {
			return ""
		}
		if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return ""
		}
		p := strings.TrimSuffix(strings.TrimRight(parsed.Path, "/"), ".git")
		return strings.Trim(p, "/")
	}
	u = strings.TrimSuffix(u, "/")
	u = strings.TrimSuffix(u, ".git")
	// SCP-style SSH URL: e.g. git@github.com:owner/repo.git
	if colon := strings.Index(u, ":"); colon > 0 {
		hostPart := u[:colon]
		pathPart := u[colon+1:]
		if !strings.Contains(hostPart, "/") && pathPart != "" && !strings.ContainsAny(pathPart, "?#") {
			return strings.Trim(pathPart, "/")
		}
	}
	return ""
}

func hasInvalidRepoSegments(parts []string) bool {
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func parseOwnerRepo(binding *domain.GitBinding) (string, string) {
	if binding.RepoOwner != "" && binding.RepoName != "" {
		return binding.RepoOwner, binding.RepoName
	}
	p := extractRepoPath(binding.RepoURL)
	if p == "" {
		return "", ""
	}
	parts := strings.Split(p, "/")
	if len(parts) != 2 || hasInvalidRepoSegments(parts) {
		return "", ""
	}
	return parts[0], parts[1]
}

func parseGitLabProject(binding *domain.GitBinding) string {
	if binding.RepoOwner != "" && binding.RepoName != "" {
		return binding.RepoOwner + "/" + binding.RepoName
	}
	p := extractRepoPath(binding.RepoURL)
	if p == "" {
		return ""
	}
	parts := strings.Split(p, "/")
	if len(parts) < 2 || hasInvalidRepoSegments(parts) {
		return ""
	}
	return strings.Join(parts, "/")
}
