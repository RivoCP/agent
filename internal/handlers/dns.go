package handlers

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

var validRRTypes = map[string]bool{
	"A": true, "AAAA": true, "CNAME": true, "MX": true, "TXT": true,
	"NS": true, "SRV": true, "CAA": true, "PTR": true, "TLSA": true,
	"SPF": true, "ALIAS": true, "DS": true, "SSHFP": true,
}

var safeRRNameRe = regexp.MustCompile(`^[a-zA-Z0-9_@*.-]{1,253}$`)

// DNSRecord represents a single DNS resource record in a zone.
type DNSRecord struct {
	Name string
	Type string
	Data string
	Aux  int
	TTL  int
}

// DNSHandler provisions BIND9 zone files (SOA + all RR types), named.conf.local entries,
// optional DNSSEC signing, and pre-reload validation via named-checkzone / named-checkconf.
type DNSHandler struct {
	runner         *execsafe.Runner
	dryRun         bool
	ZonesDir       string
	NamedConfLocal string
	DNSSECKeyDir   string
}

func NewDNSHandler(runner *execsafe.Runner, dryRun bool) *DNSHandler {
	return &DNSHandler{
		runner:         runner,
		dryRun:         dryRun,
		ZonesDir:       "/etc/bind",
		NamedConfLocal: "/etc/bind/named.conf.local",
		DNSSECKeyDir:   "/etc/bind/keys",
	}
}

func (h *DNSHandler) Tables() []string {
	return []string{"dns_soa", "dns_rr"}
}

func (h *DNSHandler) isLocalDNSActive(ctx context.Context) bool {
	if h.dryRun {
		return true
	}
	for _, unit := range []string{"bind9", "named", "pdns"} {
		if _, err := h.runner.Run(ctx, "systemctl", "is-active", "--quiet", unit); err == nil {
			return true
		}
	}
	return false
}

func (h *DNSHandler) Handle(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	if !h.dryRun && h.ZonesDir == "/etc/bind" && !h.isLocalDNSActive(ctx) {
		return "skipped local DNS sync (local DNS daemon inactive / external DNS mode)", nil
	}

	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}

	origin := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(strField(src, "origin", strField(job.Old, "origin", "")))), ".")
	if origin == "" || !isSafeDomain(origin) {
		reloads.Schedule("bind9")
		return "scheduled BIND9 zone reload for " + job.DBTable, nil
	}

	zoneFile := filepath.Join(h.ZonesDir, "pri."+origin)
	signedFile := zoneFile + ".signed"

	if job.Action == "d" && job.DBTable == "dns_soa" {
		if !h.dryRun {
			_ = os.Remove(zoneFile)
			_ = os.Remove(signedFile)
			_ = h.removeNamedConfZone(origin)
		}
		reloads.Schedule("bind9")
		return fmt.Sprintf("removed DNS zone %s and named.conf.local entry", origin), nil
	}

	ttl := intField(src, "ttl", 3600)
	refresh := intField(src, "refresh", 7200)
	retry := intField(src, "retry", 540)
	expire := intField(src, "expire", 604800)
	minimum := intField(src, "minimum", 3600)
	serial := strField(src, "serial", time.Now().UTC().Format("20060102")+"01")
	ns := ensureTrailingDot(strField(src, "ns", "ns1."+origin+"."))
	mbox := ensureTrailingDot(strings.ReplaceAll(strField(src, "mbox", "hostmaster."+origin+"."), "@", "."))

	records := extractDNSRecords(src)
	content := RenderZoneFile(origin, ns, mbox, serial, ttl, refresh, retry, expire, minimum, records)

	dnssec := boolField(src, "dnssec_wanted", false)
	activeZoneFile := zoneFile
	if dnssec {
		activeZoneFile = signedFile
	}

	if !h.dryRun {
		if err := os.MkdirAll(h.ZonesDir, 0o755); err != nil {
			return "", err
		}
		tmp := zoneFile + ".tmp"
		if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
			return "", err
		}
		if _, err := h.runner.Run(ctx, "named-checkzone", origin, tmp); err != nil {
			_ = os.Remove(tmp)
			return "", fmt.Errorf("named-checkzone failed for %s: %w", origin, err)
		}
		if err := os.Rename(tmp, zoneFile); err != nil {
			return "", err
		}

		if dnssec {
			if err := h.signZoneDNSSEC(ctx, origin, zoneFile); err != nil {
				return "", err
			}
		}

		allowTransfer := strField(src, "xfer", "none")
		if err := h.upsertNamedConfZone(origin, activeZoneFile, allowTransfer); err != nil {
			return "", err
		}
		if _, err := h.runner.Run(ctx, "named-checkconf", h.NamedConfLocal); err != nil {
			return "", fmt.Errorf("named-checkconf failed: %w", err)
		}
	}

	reloads.Schedule("bind9")
	return fmt.Sprintf("validated and wrote DNS zone %s (%d records, dnssec=%t)", origin, len(records), dnssec), nil
}

// RenderZoneFile produces a RFC-compliant BIND9 master zone file.
func RenderZoneFile(origin, ns, mbox, serial string, ttl, refresh, retry, expire, minimum int, records []DNSRecord) string {
	var b strings.Builder
	fmt.Fprintf(&b, "; Managed by RivoCP Go Agent (rivocpd) — %s\n", origin)
	fmt.Fprintf(&b, "$TTL %d\n", ttl)
	fmt.Fprintf(&b, "@ IN SOA %s %s (\n", ns, mbox)
	fmt.Fprintf(&b, "    %s ; serial\n", serial)
	fmt.Fprintf(&b, "    %d       ; refresh\n", refresh)
	fmt.Fprintf(&b, "    %d        ; retry\n", retry)
	fmt.Fprintf(&b, "    %d     ; expire\n", expire)
	fmt.Fprintf(&b, "    %d )     ; minimum\n\n", minimum)

	hasNS := false
	for _, r := range records {
		if strings.EqualFold(r.Type, "NS") && (r.Name == "@" || r.Name == origin+".") {
			hasNS = true
			break
		}
	}
	if !hasNS {
		fmt.Fprintf(&b, "@ %d IN NS %s\n", ttl, ns)
	}

	for _, r := range records {
		rrType := strings.ToUpper(strings.TrimSpace(r.Type))
		if !validRRTypes[rrType] {
			continue
		}
		name := strings.TrimSpace(r.Name)
		if name == "" {
			name = "@"
		}
		if !safeRRNameRe.MatchString(name) {
			continue
		}
		recTTL := r.TTL
		if recTTL <= 0 {
			recTTL = ttl
		}
		data := strings.TrimSpace(r.Data)
		if data == "" || strings.ContainsAny(data, "\r\n\x00") {
			continue
		}

		switch rrType {
		case "MX", "SRV":
			fmt.Fprintf(&b, "%s %d IN %s %d %s\n", name, recTTL, rrType, r.Aux, data)
		case "TXT", "SPF":
			if !strings.HasPrefix(data, "\"") {
				escaped := strings.ReplaceAll(data, "\"", "\\\"")
				data = "\"" + escaped + "\""
			}
			fmt.Fprintf(&b, "%s %d IN %s %s\n", name, recTTL, rrType, data)
		default:
			fmt.Fprintf(&b, "%s %d IN %s %s\n", name, recTTL, rrType, data)
		}
	}
	return b.String()
}

func (h *DNSHandler) signZoneDNSSEC(ctx context.Context, origin, zoneFile string) error {
	if err := os.MkdirAll(h.DNSSECKeyDir, 0o750); err != nil {
		return err
	}
	// Generate ZSK & KSK (ECDSAP256SHA256)
	if _, err := h.runner.Run(ctx, "dnssec-keygen", "-K", h.DNSSECKeyDir, "-a", "ECDSAP256SHA256", "-n", "ZONE", origin); err != nil {
		return fmt.Errorf("dnssec-keygen ZSK failed: %w", err)
	}
	if _, err := h.runner.Run(ctx, "dnssec-keygen", "-K", h.DNSSECKeyDir, "-f", "KSK", "-a", "ECDSAP256SHA256", "-n", "ZONE", origin); err != nil {
		return fmt.Errorf("dnssec-keygen KSK failed: %w", err)
	}
	if _, err := h.runner.Run(ctx, "dnssec-signzone", "-K", h.DNSSECKeyDir, "-A", "-N", "INCREMENT", "-o", origin, "-t", zoneFile); err != nil {
		return fmt.Errorf("dnssec-signzone failed: %w", err)
	}
	return nil
}

func (h *DNSHandler) upsertNamedConfZone(origin, zoneFile, allowTransfer string) error {
	existing, _ := os.ReadFile(h.NamedConfLocal)
	cleaned := stripNamedZoneBlock(string(existing), origin)

	xfer := "none;"
	if allowTransfer != "" && allowTransfer != "none" {
		parts := strings.Split(allowTransfer, ",")
		var safeParts []string
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" && !strings.ContainsAny(p, ";{}\r\n") {
				safeParts = append(safeParts, p+";")
			}
		}
		if len(safeParts) > 0 {
			xfer = strings.Join(safeParts, " ")
		}
	}

	block := fmt.Sprintf("\n// rivocp-zone-start:%s\nzone \"%s\" {\n    type master;\n    file \"%s\";\n    allow-transfer { %s };\n};\n// rivocp-zone-end:%s\n",
		origin, origin, filepath.ToSlash(zoneFile), xfer, origin)

	if err := os.MkdirAll(filepath.Dir(h.NamedConfLocal), 0o755); err != nil {
		return err
	}
	return atomicWriteFile(h.NamedConfLocal, []byte(strings.TrimSpace(cleaned)+"\n"+block), 0o644)
}

func (h *DNSHandler) removeNamedConfZone(origin string) error {
	existing, err := os.ReadFile(h.NamedConfLocal)
	if err != nil {
		return nil
	}
	cleaned := stripNamedZoneBlock(string(existing), origin)
	return atomicWriteFile(h.NamedConfLocal, []byte(strings.TrimSpace(cleaned)+"\n"), 0o644)
}

func stripNamedZoneBlock(content, origin string) string {
	startMarker := "// rivocp-zone-start:" + origin
	endMarker := "// rivocp-zone-end:" + origin
	startIdx := strings.Index(content, startMarker)
	if startIdx == -1 {
		return content
	}
	endIdx := strings.Index(content[startIdx:], endMarker)
	if endIdx == -1 {
		return content
	}
	return content[:startIdx] + content[startIdx+endIdx+len(endMarker):]
}

func extractDNSRecords(src map[string]any) []DNSRecord {
	var out []DNSRecord
	// Batch of records provided under "records"
	if rawList, ok := src["records"].([]any); ok {
		for _, item := range rawList {
			if m, ok := item.(map[string]any); ok {
				out = append(out, DNSRecord{
					Name: strField(m, "name", "@"),
					Type: strField(m, "type", ""),
					Data: strField(m, "data", ""),
					Aux:  intField(m, "aux", 0),
					TTL:  intField(m, "ttl", 3600),
				})
			}
		}
	}
	// Single dns_rr payload
	if rrType := strField(src, "type", ""); rrType != "" {
		out = append(out, DNSRecord{
			Name: strField(src, "name", "@"),
			Type: rrType,
			Data: strField(src, "data", ""),
			Aux:  intField(src, "aux", 0),
			TTL:  intField(src, "ttl", 3600),
		})
	}
	return out
}

func ensureTrailingDot(s string) string {
	s = strings.TrimSpace(s)
	if s != "" && !strings.HasSuffix(s, ".") {
		return s + "."
	}
	return s
}
