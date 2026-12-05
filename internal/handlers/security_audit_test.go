package handlers

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

func TestSecurityAuditHandlerAllScannersAndParsers(t *testing.T) {
	runner := execsafe.NewRunner(true)
	h := NewSecurityAuditHandler(runner, false)
	reportFile := filepath.Join(t.TempDir(), "lynis-report.dat")
	_ = os.WriteFile(reportFile, []byte("hardening_index=84\nwarning[]=SSH-7408|Root login enabled\nsuggestion[]=KRNL-6000|Tune sysctl\n"), 0o644)
	h.LynisReportPath = reportFile

	msg, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_security_audits",
		Action:  "i",
		New:     map[string]any{"scanner": "all", "target": "web.le-wi.xyz"},
	}, NewReloadQueue())
	if err != nil {
		t.Fatalf("SecurityAuditHandler failed: %v", err)
	}
	if !strings.Contains(msg, "lynis=84/100") {
		t.Fatalf("expected lynis score in message, got: %s", msg)
	}
	if !hasRecordedCmd(runner.Recorded, "lynis", "audit") ||
		!hasRecordedCmd(runner.Recorded, "trivy", "rootfs") ||
		!hasRecordedCmd(runner.Recorded, "testssl.sh", "web.le-wi.xyz:443") {
		t.Fatalf("expected lynis, trivy, and testssl.sh recorded: %+v", runner.Recorded)
	}

	// Verify Trivy JSON parser
	c, hi, m, tf := ParseTrivyJSON(`{"Results":[{"Target":"composer.lock","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","PkgName":"foo","InstalledVersion":"1.0","FixedVersion":"1.1","Severity":"CRITICAL"}]}]}`)
	if c != 1 || hi != 0 || m != 0 || len(tf) != 1 {
		t.Fatalf("unexpected Trivy parse: c=%d h=%d m=%d len=%d", c, hi, m, len(tf))
	}

	// Verify testssl.sh JSON parser
	grade, sf := ParseTestSSLJSON(`[{"id":"overall_grade","severity":"OK","finding":"A+"},{"id":"HSTS","severity":"MEDIUM","finding":"HSTS missing"}]`)
	if grade != "A+" || len(sf) != 1 {
		t.Fatalf("unexpected testssl parse: grade=%s len=%d", grade, len(sf))
	}

	// Invalid domain rejected
	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_security_audits",
		Action:  "i",
		New:     map[string]any{"scanner": "testssl", "target": "evil.com;rm -rf /"},
	}, NewReloadQueue()); err == nil {
		t.Fatalf("expected invalid testssl domain to be rejected")
	}
}
