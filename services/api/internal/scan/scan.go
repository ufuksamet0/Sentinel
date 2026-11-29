package scan

import (
	"os/exec"
	"strings"
)

// Adapters probe real binaries; absent → synthetic fixture findings (labeled, never as real).

func Has(bin string) bool {
	_, err := exec.LookPath(bin)
	return err == nil
}

func Backends() []string {
	var out []string
	for _, b := range []string{"trivy", "gitleaks", "osv-scanner"} {
		if Has(b) {
			out = append(out, b)
		}
	}
	return out
}

func SyntheticFindings(target string) [][3]string {
	// [severity, title, detail] — clearly synthetic demo fixture.
	return [][3]string{
		{"medium", "demo: outdated base image", "fixture: target " + target + " pins a synthetic old digest"},
		{"low", "demo: verbose error page", "fixture: stack traces enabled in synthetic config"},
		{"info", "demo: SBOM recorded", "fixture SBOM for " + target + " (synthetic, 3 packages)"},
	}
}

func LooksLikeEnrolled(target string) bool { return strings.TrimSpace(target) != "" }
