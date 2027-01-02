package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"
)

var (
	reCrowdSecWebUiImage = regexp.MustCompile(`^ghcr\.io/(goover|theduffman85)/crowdsec-web-ui:[a-zA-Z0-9._-]{1,64}$`)
	reCrowdSecBasePath   = regexp.MustCompile(`^(/[a-zA-Z0-9_-]{1,32})?$`)
	reEnrollToken        = regexp.MustCompile(`^[A-Za-z0-9._-]{8,256}$`)
	reAllowedIP          = regexp.MustCompile(`^[0-9a-fA-F.:/,]{0,128}$`)
)

const (
	crowdsecWebUiContainer = "rivocp-crowdsec-web-ui"
	crowdsecNodeAgentBin   = "/usr/local/bin/crowdsec-node-agent"
	crowdsecNodeAgentEnv   = "/etc/crowdsec-node-agent.env"
	crowdsecNodeAgentUnit  = "/etc/systemd/system/crowdsec-node-agent.service"
)

func (h *DatabaseOpsHandler) handleCrowdSecWebUiOp(ctx context.Context, opType string, payload map[string]any) (string, error) {
	switch opType {
	case "crowdsec_webui_install":
		image := strings.TrimSpace(strField(payload, "image", "ghcr.io/goover/crowdsec-web-ui:latest"))
		if !reCrowdSecWebUiImage.MatchString(image) {
			return "", fmt.Errorf("crowdsec_webui: disallowed docker image %q", image)
		}

		port := intField(payload, "port", 8096)
		if port < 1024 || port > 65535 {
			return "", fmt.Errorf("crowdsec_webui: invalid loopback port %d (must be 1024-65535)", port)
		}

		basePath := strings.TrimSpace(strField(payload, "base_path", ""))
		if !reCrowdSecBasePath.MatchString(basePath) {
			return "", fmt.Errorf("crowdsec_webui: invalid base_path %q", basePath)
		}

		lapiURL := strings.TrimSpace(strField(payload, "lapi_url", "http://host.docker.internal:8085"))
		if !isSafeHTTPURL(lapiURL) {
			return "", fmt.Errorf("crowdsec_webui: invalid lapi_url %q", lapiURL)
		}

		lapiPass := randomHexSecret(24)
		sessionSecret := randomHexSecret(32)

		if h.dryRun {
			return fmt.Sprintf("dry-run: deploy %s on 127.0.0.1:%d (lapi=%s)", image, port, lapiURL), nil
		}

		// Register or rotate a dedicated CrowdSec LAPI machine account when cscli is present locally.
		_, _ = h.runner.Run(ctx, "cscli", "machines", "add", "rivocp-webui", "--password", lapiPass, "--force")

		// Pull latest image & replace existing container cleanly.
		_, _ = h.runner.Run(ctx, "docker", "pull", image)
		_, _ = h.runner.Run(ctx, "docker", "rm", "-f", crowdsecWebUiContainer)

		args := []string{
			"run", "-d",
			"--name", crowdsecWebUiContainer,
			"--restart", "unless-stopped",
			"-p", fmt.Sprintf("127.0.0.1:%d:3000", port),
			"--add-host", "host.docker.internal:host-gateway",
			"-v", "rivocp_crowdsec_webui_data:/app/data",
			"-e", "CONFIG_STORAGE_WAL_ENABLED=true",
			"-e", "CONFIG_INSTANCE_LAPI_URL=" + lapiURL,
			"-e", "CONFIG_INSTANCE_LAPI_AUTH_USERNAME=rivocp-webui",
			"-e", "CONFIG_INSTANCE_LAPI_AUTH_PASSWORD=" + lapiPass,
			"-e", "CONFIG_AUTH_SESSION_SECRET=" + sessionSecret,
		}
		if basePath != "" {
			args = append(args, "-e", "CONFIG_SERVER_BASE_PATH="+basePath)
		}
		args = append(args, image)

		if _, err := h.runner.Run(ctx, "docker", args...); err != nil {
			return "", fmt.Errorf("crowdsec_webui: docker run failed: %w", err)
		}
		return fmt.Sprintf("deployed %s on 127.0.0.1:%d", image, port), nil

	case "crowdsec_webui_uninstall":
		if h.dryRun {
			return fmt.Sprintf("dry-run: remove container %s", crowdsecWebUiContainer), nil
		}
		_, _ = h.runner.Run(ctx, "docker", "rm", "-f", crowdsecWebUiContainer)
		return fmt.Sprintf("removed container %s", crowdsecWebUiContainer), nil

	case "crowdsec_webui_enroll":
		hubURL := strings.TrimRight(strings.TrimSpace(strField(payload, "hub_url", "")), "/")
		token := strings.TrimSpace(strField(payload, "enrollment_token", ""))
		agentPort := intField(payload, "agent_port", 8097)
		allowedIP := strings.TrimSpace(strField(payload, "allowed_ip", ""))
		if !isSafeHTTPURL(hubURL) {
			return "", fmt.Errorf("crowdsec_webui_enroll: invalid hub_url %q", hubURL)
		}
		if !reEnrollToken.MatchString(token) {
			return "", fmt.Errorf("crowdsec_webui_enroll: invalid enrollment_token format")
		}
		if agentPort < 1024 || agentPort > 65535 || agentPort == 8095 {
			return "", fmt.Errorf("crowdsec_webui_enroll: invalid agent_port %d (8095 is reserved for RivoCP Web-SSH)", agentPort)
		}
		if !reAllowedIP.MatchString(allowedIP) {
			return "", fmt.Errorf("crowdsec_webui_enroll: invalid allowed_ip %q", allowedIP)
		}
		if h.dryRun {
			return fmt.Sprintf("dry-run: install crowdsec-node-agent (port %d) & enroll with %s", agentPort, hubURL), nil
		}
		return h.installAndEnrollNodeAgent(ctx, hubURL, token, agentPort, allowedIP)

	default:
		return "", fmt.Errorf("crowdsec_webui: unknown operation %q", opType)
	}
}

func (h *DatabaseOpsHandler) installAndEnrollNodeAgent(ctx context.Context, hubURL, enrollToken string, agentPort int, allowedIP string) (string, error) {
	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		return "", fmt.Errorf("crowdsec_webui_enroll: unsupported arch %q", arch)
	}

	// 1. Download crowdsec-node-agent binary from gOOvER/crowdsec-web-ui releases if missing
	if _, err := os.Stat(crowdsecNodeAgentBin); err != nil {
		dlURL := fmt.Sprintf("https://github.com/gOOvER/crowdsec-web-ui/releases/download/agent-latest/crowdsec-node-agent-linux-%s", arch)
		httpClient := &http.Client{Timeout: 60 * time.Second}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
		if err != nil {
			return "", err
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return "", fmt.Errorf("crowdsec_webui_enroll: download agent failed: %w", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 50<<20))
		resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("crowdsec_webui_enroll: download agent returned HTTP %d", resp.StatusCode)
		}
		if err := atomicWriteFile(crowdsecNodeAgentBin, body, 0o755); err != nil {
			return "", err
		}
	}

	// 2. Write /etc/crowdsec-node-agent.env (0600) & systemd unit
	agentToken := randomHexSecret(24)
	envLines := []string{
		fmt.Sprintf("AGENT_PORT=%d", agentPort),
		fmt.Sprintf("AGENT_TOKEN=%s", agentToken),
	}
	if allowedIP != "" {
		envLines = append(envLines, fmt.Sprintf("ALLOWED_IP=%s", allowedIP))
	}
	if err := atomicWriteFile(crowdsecNodeAgentEnv, []byte(strings.Join(envLines, "\n")+"\n"), 0o600); err != nil {
		return "", err
	}

	unit := `[Unit]
Description=CrowdSec Node Agent (RivoCP Fleet Integration)
After=network-online.target crowdsec.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/crowdsec-node-agent.env
ExecStart=/usr/local/bin/crowdsec-node-agent
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
`
	if err := atomicWriteFile(crowdsecNodeAgentUnit, []byte(unit), 0o644); err != nil {
		return "", err
	}

	_, _ = h.runner.Run(ctx, "systemctl", "daemon-reload")
	if _, err := h.runner.Run(ctx, "systemctl", "enable", "--now", "crowdsec-node-agent.service"); err != nil {
		return "", fmt.Errorf("crowdsec_webui_enroll: failed to start crowdsec-node-agent.service: %w", err)
	}
	if allowedIP != "" {
		_, _ = h.runner.Run(ctx, "ufw", "allow", "from", allowedIP, "to", "any", "port", fmt.Sprintf("%d", agentPort), "proto", "tcp")
	}

	// 3. Submit auto-enrollment request to CrowdSec Web UI Hub (/api/agents/enroll)
	hostname, _ := os.Hostname()
	publicIP := detectPublicIPv4(ctx)
	if publicIP == "" {
		publicIP = "127.0.0.1"
	}
	enrollBody, _ := json.Marshal(map[string]string{
		"hostname":        hostname,
		"agentUrl":        fmt.Sprintf("http://%s:%d", publicIP, agentPort),
		"agentToken":      agentToken,
		"remoteIp":        publicIP,
		"os":              runtime.GOOS,
		"arch":            arch,
		"crowdsecVersion": "",
		"agentVersion":    "agent-latest",
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hubURL+"/api/agents/enroll", bytes.NewReader(enrollBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+enrollToken)
	req.Header.Set("Content-Type", "application/json")

	httpClient := &http.Client{Timeout: 15 * time.Second}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("crowdsec_webui_enroll: POST %s/api/agents/enroll failed: %w", hubURL, err)
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("crowdsec_webui_enroll: hub returned HTTP %d", resp.StatusCode)
	}

	return fmt.Sprintf("installed crowdsec-node-agent (:%d) & enrolled %s with %s", agentPort, hostname, hubURL), nil
}

func detectPublicIPv4(ctx context.Context) string {
	client := &http.Client{Timeout: 4 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.ipify.org", nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	return strings.TrimSpace(string(b))
}

func isSafeHTTPURL(raw string) bool {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n'\"`$;|&") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	return scheme == "http" || scheme == "https"
}
