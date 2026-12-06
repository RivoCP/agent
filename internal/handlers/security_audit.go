package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

// AuditFinding represents a normalized finding from Lynis, Trivy, or testssl.sh.
type AuditFinding struct {
	Scanner  string `json:"scanner"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
}

// AuditResult aggregates scores, grades, severity counters, and findings.
type AuditResult struct {
	Score    int            `json:"score"`
	Grade    string         `json:"grade"`
	Critical int            `json:"critical_count"`
	High     int            `json:"high_count"`
	Medium   int            `json:"medium_count"`
	Low      int            `json:"low_count"`
	Findings []AuditFinding `json:"findings"`
}

// SecurityAuditHandler executes allowlisted open-source security scanners
// (Lynis, Trivy, testssl.sh) triggered via rivo_security_audits datalog events.
type SecurityAuditHandler struct {
	runner          *execsafe.Runner
	dryRun          bool
	LynisReportPath string
}

func NewSecurityAuditHandler(runner *execsafe.Runner, dryRun bool) *SecurityAuditHandler {
	return &SecurityAuditHandler{
		runner:          runner,
		dryRun:          dryRun,
		LynisReportPath: "/var/log/lynis-report.dat",
	}
}

func (h *SecurityAuditHandler) Tables() []string {
	return []string{"rivo_security_audits"}
}

func (h *SecurityAuditHandler) Handle(ctx context.Context, job datalog.Job, _ *ReloadQueue) (string, error) {
	if job.Action == "d" {
		return "security audit record deleted (no-op)", nil
	}

	scanner := strings.ToLower(strings.TrimSpace(strField(job.New, "scanner", "all")))
	target := strings.ToLower(strings.TrimSpace(strField(job.New, "target", "")))

	var res AuditResult
	var parts []string

	if scanner == "lynis" || scanner == "all" {
		if !h.dryRun {
			if _, err := exec.LookPath("lynis"); err != nil {
				return "", fmt.Errorf("security audit: lynis is not installed on this server (install with: apt install -y lynis)")
			}
		}
		if _, err := h.runner.RunWithTimeout(ctx, 5*time.Minute, "lynis", "audit", "system", "--quick", "--quiet", "--no-colors"); err != nil {
			return "", fmt.Errorf("security audit: lynis failed: %w", err)
		}
		if raw, err := os.ReadFile(h.LynisReportPath); err == nil {
			score, findings := ParseLynisReport(string(raw))
			res.Score = score
			res.Findings = append(res.Findings, findings...)
			for _, f := range findings {
				if f.Severity == "high" {
					res.High++
				} else {
					res.Low++
				}
			}
			parts = append(parts, fmt.Sprintf("lynis=%d/100", score))
		} else {
			parts = append(parts, "lynis=ok")
		}
	}

	if scanner == "trivy" || scanner == "all" {
		if !h.dryRun {
			if _, err := exec.LookPath("trivy"); err != nil {
				return "", fmt.Errorf("security audit: trivy is not installed on this server")
			}
		}
		// Trivy `fs`/`rootfs` accepts strictly ONE target path per invocation.
		trivyTargets := []string{"/etc", "/var/www"}
		var tc, thi, tm int
		for _, scanPath := range trivyTargets {
			out, err := h.runner.RunWithTimeout(ctx, 5*time.Minute, "trivy", "fs", "--format", "json", "--severity", "CRITICAL,HIGH,MEDIUM", "--quiet", scanPath)
			if err != nil {
				return "", fmt.Errorf("security audit: trivy failed on %s: %w", scanPath, err)
			}
			c, hi, m, findings := ParseTrivyJSON(out.Stdout)
			tc += c
			thi += hi
			tm += m
			res.Findings = append(res.Findings, findings...)
		}
		res.Critical += tc
		res.High += thi
		res.Medium += tm
		parts = append(parts, fmt.Sprintf("trivy=%dC/%dH/%dM", tc, thi, tm))
	}

	if scanner == "testssl" || (scanner == "all" && target != "") {
		if !isSafeDomain(target) {
			return "", fmt.Errorf("security audit: invalid testssl target domain %q", target)
		}
		if !h.dryRun {
			if _, err := exec.LookPath("testssl.sh"); err != nil {
				return "", fmt.Errorf("security audit: testssl.sh is not installed on this server (install with: apt install -y testssl.sh)")
			}
		}
		tmpFile, err := os.CreateTemp("", "rivocp-testssl-*.json")
		if err != nil {
			return "", fmt.Errorf("security audit: create temp file for testssl.sh: %w", err)
		}
		tmpPath := tmpFile.Name()
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		defer os.Remove(tmpPath)

		if _, err := h.runner.RunWithTimeout(ctx, 5*time.Minute, "testssl.sh", "--quiet", "--fast", "--connect-timeout", "5", "--openssl-timeout", "5", "-p", "-S", "-h", "--jsonfile", tmpPath, target+":443"); err != nil {
			return "", fmt.Errorf("security audit: testssl.sh failed: %w", err)
		}
		rawJSON := ""
		if b, err := os.ReadFile(tmpPath); err == nil {
			rawJSON = string(b)
		}
		grade, findings := ParseTestSSLJSON(rawJSON)
		res.Grade = grade
		res.Findings = append(res.Findings, findings...)
		parts = append(parts, "tls="+grade)
	}

	return fmt.Sprintf("completed security audit (%s): %s (%d findings)", scanner, strings.Join(parts, ", "), len(res.Findings)), nil
}

// ParseLynisReport extracts hardening_index, warning[], and suggestion[] lines from lynis-report.dat.
func ParseLynisReport(raw string) (int, []AuditFinding) {
	score := 0
	var findings []AuditFinding
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "hardening_index=") {
			if n, err := strconv.Atoi(strings.TrimPrefix(line, "hardening_index=")); err == nil {
				score = n
			}
		} else if strings.HasPrefix(line, "warning[]=") {
			val := strings.TrimPrefix(line, "warning[]=")
			parts := strings.Split(val, "|")
			findings = append(findings, AuditFinding{
				Scanner:  "lynis",
				Severity: "high",
				Title:    parts[0],
				Detail:   val,
			})
		} else if strings.HasPrefix(line, "suggestion[]=") {
			val := strings.TrimPrefix(line, "suggestion[]=")
			parts := strings.Split(val, "|")
			findings = append(findings, AuditFinding{
				Scanner:  "lynis",
				Severity: "low",
				Title:    parts[0],
				Detail:   val,
			})
		}
	}
	return score, findings
}

// ParseTrivyJSON extracts CVE severity counts and findings from `trivy --format json` output.
func ParseTrivyJSON(raw string) (critical, high, medium int, findings []AuditFinding) {
	if strings.TrimSpace(raw) == "" {
		return 0, 0, 0, nil
	}
	var doc struct {
		Results []struct {
			Target          string `json:"Target"`
			Vulnerabilities []struct {
				VulnerabilityID  string `json:"VulnerabilityID"`
				PkgName          string `json:"PkgName"`
				InstalledVersion string `json:"InstalledVersion"`
				FixedVersion     string `json:"FixedVersion"`
				Severity         string `json:"Severity"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return 0, 0, 0, nil
	}
	for _, r := range doc.Results {
		for _, v := range r.Vulnerabilities {
			sev := strings.ToLower(v.Severity)
			switch sev {
			case "critical":
				critical++
			case "high":
				high++
			case "medium":
				medium++
			}
			findings = append(findings, AuditFinding{
				Scanner:  "trivy",
				Severity: sev,
				Title:    fmt.Sprintf("%s (%s %s)", v.VulnerabilityID, v.PkgName, v.InstalledVersion),
				Detail:   fmt.Sprintf("Target: %s · Fix: %s", r.Target, v.FixedVersion),
			})
		}
	}
	return critical, high, medium, findings
}

// ParseTestSSLJSON extracts overall_grade and HIGH/CRITICAL findings from testssl.sh JSON output.
func ParseTestSSLJSON(raw string) (string, []AuditFinding) {
	if strings.TrimSpace(raw) == "" {
		return "N/A", nil
	}
	var entries []struct {
		ID       string `json:"id"`
		Severity string `json:"severity"`
		Finding  string `json:"finding"`
	}
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return "N/A", nil
	}
	grade := "N/A"
	var findings []AuditFinding
	for _, e := range entries {
		if e.ID == "overall_grade" && e.Finding != "" {
			grade = e.Finding
		}
		sev := strings.ToUpper(e.Severity)
		if sev == "CRITICAL" || sev == "HIGH" || sev == "MEDIUM" {
			findings = append(findings, AuditFinding{
				Scanner:  "testssl",
				Severity: strings.ToLower(sev),
				Title:    e.ID,
				Detail:   e.Finding,
			})
		}
	}
	return grade, findings
}
