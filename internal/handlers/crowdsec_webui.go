package handlers

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var (
	reCrowdSecWebUiImage = regexp.MustCompile(`^ghcr\.io/(goover|theduffman85)/crowdsec-web-ui:[a-zA-Z0-9._-]{1,64}$`)
	reCrowdSecBasePath   = regexp.MustCompile(`^(/[a-zA-Z0-9_-]{1,32})?$`)
	reEnrollToken        = regexp.MustCompile(`^[A-Za-z0-9._-]{8,256}$`)
)

const crowdsecWebUiContainer = "rivocp-crowdsec-web-ui"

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
		if !isSafeHTTPURL(hubURL) {
			return "", fmt.Errorf("crowdsec_webui_enroll: invalid hub_url %q", hubURL)
		}
		if !reEnrollToken.MatchString(token) {
			return "", fmt.Errorf("crowdsec_webui_enroll: invalid enrollment_token format")
		}
		if h.dryRun {
			return fmt.Sprintf("dry-run: enroll node with %s", hubURL), nil
		}
		if _, err := h.runner.Run(ctx, "crowdsec-web-ui-agent", "enroll", "--url", hubURL, "--token", token); err != nil {
			return "", fmt.Errorf("crowdsec_webui_enroll: agent enrollment failed (ensure crowdsec-web-ui-agent is installed): %w", err)
		}
		return fmt.Sprintf("enrolled node with CrowdSec Web UI hub %s", hubURL), nil

	default:
		return "", fmt.Errorf("crowdsec_webui: unknown operation %q", opType)
	}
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
