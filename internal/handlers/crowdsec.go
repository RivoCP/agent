package handlers

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

var (
	reCSDuration   = regexp.MustCompile(`^\d{1,5}[smhd]$`)
	reCSCollection = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,48}/[a-zA-Z0-9._-]{1,64}$`)
	reCSValue      = regexp.MustCompile(`^[a-zA-Z0-9.:/_-]{1,128}$`)
)

// CrowdSecHandler synchronizes RivoCP multi-server CrowdSec tables
// (`rivo_crowdsec_decisions`, `rivo_crowdsec_allowlists`, `rivo_crowdsec_nodes`)
// directly with local CrowdSec (`cscli` + allowlist parser YAML).
type CrowdSecHandler struct {
	runner        *execsafe.Runner
	dryRun        bool
	AllowlistPath string
}

func NewCrowdSecHandler(runner *execsafe.Runner, dryRun bool) *CrowdSecHandler {
	return &CrowdSecHandler{
		runner:        runner,
		dryRun:        dryRun,
		AllowlistPath: "/etc/crowdsec/parsers/s02-enrich/rivocp-allowlist.yaml",
	}
}

func (h *CrowdSecHandler) Tables() []string {
	return []string{"rivo_crowdsec_decisions", "rivo_crowdsec_allowlists", "rivo_crowdsec_nodes"}
}

func (h *CrowdSecHandler) Handle(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	switch job.DBTable {
	case "rivo_crowdsec_decisions":
		return h.handleDecision(ctx, job)
	case "rivo_crowdsec_allowlists":
		return h.handleAllowlist(ctx, job, reloads)
	case "rivo_crowdsec_nodes":
		return h.handleNode(ctx, job, reloads)
	default:
		return fmt.Sprintf("crowdsec: skipped %s", job.DBTable), nil
	}
}

func (h *CrowdSecHandler) handleDecision(ctx context.Context, job datalog.Job) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}
	scope := strings.TrimSpace(strField(src, "scope", "Ip"))
	value := strings.TrimSpace(strField(src, "value", ""))
	decType := strings.ToLower(strings.TrimSpace(strField(src, "decision_type", "ban")))
	duration := strings.TrimSpace(strField(src, "duration", "24h"))
	reason := strings.TrimSpace(strField(src, "reason", "manual/rivocp"))

	if value == "" || !reCSValue.MatchString(value) {
		return "", fmt.Errorf("crowdsec: invalid decision value %q", value)
	}
	if decType != "ban" && decType != "captcha" && decType != "throttle" {
		decType = "ban"
	}
	if !reCSDuration.MatchString(duration) {
		duration = "24h"
	}

	if job.Action == "d" || !boolField(src, "active", true) {
		if h.dryRun {
			return fmt.Sprintf("dry-run: cscli decisions delete --value %s", value), nil
		}
		_, _ = h.runner.Run(ctx, "cscli", "decisions", "delete", "--value", value)
		return fmt.Sprintf("removed CrowdSec decision for %s", value), nil
	}

	flag := "--ip"
	switch strings.ToLower(scope) {
	case "range":
		flag = "--range"
	case "ip":
		flag = "--ip"
	default:
		flag = "--value"
	}

	if h.dryRun {
		return fmt.Sprintf("dry-run: cscli decisions add %s %s --duration %s --type %s", flag, value, duration, decType), nil
	}
	args := []string{"decisions", "add", flag, value, "--duration", duration, "--type", decType, "--reason", reason}
	if _, err := h.runner.Run(ctx, "cscli", args...); err != nil {
		return "", fmt.Errorf("crowdsec: cscli decisions add failed: %w", err)
	}
	return fmt.Sprintf("added CrowdSec %s for %s (%s)", decType, value, duration), nil
}

func (h *CrowdSecHandler) handleAllowlist(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}
	cidr := strings.TrimSpace(strField(src, "cidr", ""))
	if cidr == "" {
		return "crowdsec: empty allowlist cidr (skipped)", nil
	}
	ipPart := strings.SplitN(cidr, "/", 2)[0]
	if net.ParseIP(ipPart) == nil {
		return "", fmt.Errorf("crowdsec: invalid allowlist IP/CIDR %q", cidr)
	}

	if h.dryRun {
		reloads.Schedule("crowdsec")
		return fmt.Sprintf("dry-run: sync CrowdSec allowlist %s (%s)", cidr, job.Action), nil
	}

	// Read existing CIDRs from rivocp-allowlist.yaml, apply add/remove, write atomically.
	existing := map[string]bool{}
	if data, err := os.ReadFile(h.AllowlistPath); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			t := strings.TrimSpace(line)
			if strings.HasPrefix(t, "- ") {
				entry := strings.Trim(strings.TrimPrefix(t, "- "), "\"' ")
				if entry != "" {
					existing[entry] = true
				}
			}
		}
	}

	if job.Action == "d" || !boolField(src, "active", true) {
		delete(existing, cidr)
	} else {
		existing[cidr] = true
	}

	var b strings.Builder
	b.WriteString("name: rivocp/allowlist\n")
	b.WriteString("description: \"RivoCP managed trusted IP/CIDR allowlist\"\n")
	b.WriteString("whitelist:\n")
	b.WriteString("  reason: \"RivoCP trusted infrastructure\"\n")
	b.WriteString("  cidr:\n")
	if len(existing) == 0 {
		b.WriteString("    - \"127.0.0.1/32\"\n")
	} else {
		for entry := range existing {
			b.WriteString(fmt.Sprintf("    - %q\n", entry))
		}
	}

	_ = os.MkdirAll(filepath.Dir(h.AllowlistPath), 0o755)
	if err := atomicWriteFile(h.AllowlistPath, []byte(b.String()), 0o644); err != nil {
		return "", err
	}
	reloads.Schedule("crowdsec")
	return fmt.Sprintf("updated CrowdSec allowlist (%s)", cidr), nil
}

func (h *CrowdSecHandler) handleNode(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	if job.Action == "d" {
		return "crowdsec: node record deleted (no-op)", nil
	}
	rawCols := strings.TrimSpace(strField(job.New, "collections", ""))
	if rawCols == "" {
		return "crowdsec: no collections specified (no-op)", nil
	}

	var valid []string
	for _, part := range strings.FieldsFunc(rawCols, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' }) {
		p := strings.TrimSpace(part)
		if reCSCollection.MatchString(p) {
			valid = append(valid, p)
		}
	}
	if len(valid) == 0 {
		return "crowdsec: no valid collections to install", nil
	}

	if h.dryRun {
		reloads.Schedule("crowdsec")
		return fmt.Sprintf("dry-run: cscli collections install %s", strings.Join(valid, " ")), nil
	}

	args := append([]string{"collections", "install"}, valid...)
	if _, err := h.runner.Run(ctx, "cscli", args...); err != nil {
		return "", fmt.Errorf("crowdsec: cscli collections install failed: %w", err)
	}
	reloads.Schedule("crowdsec")
	return fmt.Sprintf("installed %d CrowdSec collection(s)", len(valid)), nil
}
