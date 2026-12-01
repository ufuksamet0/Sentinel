package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type Result struct{ Severity, Title string }

// Run executes fixed scanners only inside the operator-configured authorized root.
func Run(ctx context.Context, backend, root, target string) ([]Result, error) {
	if root == "" {
		return nil, fmt.Errorf("configure SCAN_ROOT before scanning local files")
	}
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, fmt.Errorf("scan root unavailable")
	}
	candidate := target
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(root, candidate)
	}
	candidate, err = filepath.EvalSymlinks(candidate)
	if err != nil {
		return nil, fmt.Errorf("scan target unavailable")
	}
	relative, err := filepath.Rel(root, candidate)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return nil, fmt.Errorf("target outside authorized scan root")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var data []byte
	switch backend {
	case "trivy":
		cmd := exec.CommandContext(ctx, "trivy", "fs", "--quiet", "--format", "json", "--scanners", "vuln", candidate)
		data, err = cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("trivy failed or unavailable")
		}
		var report struct {
			Results []struct {
				Vulnerabilities []struct{ VulnerabilityID, Severity, Title string }
			}
		}
		if json.Unmarshal(data, &report) != nil {
			return nil, fmt.Errorf("invalid trivy output")
		}
		out := []Result{}
		for _, r := range report.Results {
			for _, v := range r.Vulnerabilities {
				out = append(out, Result{strings.ToLower(v.Severity), v.VulnerabilityID + ": " + v.Title})
			}
		}
		return out, nil
	case "gitleaks":
		file, err := os.CreateTemp("", "sentinel-scan-*.json")
		if err != nil {
			return nil, err
		}
		path := file.Name()
		file.Close()
		defer os.Remove(path)
		cmd := exec.CommandContext(ctx, "gitleaks", "dir", "--no-banner", "--redact", "--report-format", "json", "--report-path", path, candidate)
		err = cmd.Run()
		if err != nil {
			if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 {
				return nil, fmt.Errorf("gitleaks failed or unavailable")
			}
		}
		data, err = os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("scanner report unavailable")
		}
		var report []struct {
			RuleID, Description, File string
			StartLine                 int
		}
		if json.Unmarshal(data, &report) != nil {
			return nil, fmt.Errorf("invalid gitleaks output")
		}
		out := []Result{}
		for _, v := range report {
			out = append(out, Result{"high", fmt.Sprintf("%s: %s (%s:%d)", v.RuleID, v.Description, filepath.Base(v.File), v.StartLine)})
		}
		return out, nil
	default:
		return nil, fmt.Errorf("backend must be trivy or gitleaks")
	}
}
