package handlers

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
	"github.com/RivoCP/agent/internal/formatter"
)

// DockerHandler manages Docker Compose stacks with optional GitHub git sync,
// Traefik v3 automatic label overrides, or NGINX HTTP/2+3 WebSocket reverse proxy routing.
type DockerHandler struct {
	runner              *execsafe.Runner
	dryRun              bool
	StacksBaseDir       string
	NginxSitesAvailable string
	NginxSitesEnabled   string
	CaddySitesAvailable string
	CaddySitesEnabled   string
	AcmeWebroot         string
}

func NewDockerHandler(runner *execsafe.Runner, dryRun bool) *DockerHandler {
	return &DockerHandler{
		runner:              runner,
		dryRun:              dryRun,
		StacksBaseDir:       "/opt/rivocp-stacks",
		NginxSitesAvailable: "/etc/nginx/sites-available",
		NginxSitesEnabled:   "/etc/nginx/sites-enabled",
		CaddySitesAvailable: "/etc/caddy/sites-available",
		CaddySitesEnabled:   "/etc/caddy/sites-enabled",
		AcmeWebroot:         "/usr/local/rivocp/interface/acme",
	}
}

func (h *DockerHandler) Tables() []string {
	return []string{"rivo_docker_stacks"}
}

func (h *DockerHandler) Handle(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}

	stackName := strings.TrimSpace(strField(src, "stack_name", ""))
	if !safeIdentRe.MatchString(stackName) {
		return "", fmt.Errorf("docker handler: invalid stack_name %q", stackName)
	}

	stackDir := filepath.Join(filepath.Clean(h.StacksBaseDir), stackName)
	domain := strings.ToLower(strings.TrimSpace(strField(src, "domain", "")))
	if domain != "" && !isSafeDomain(domain) {
		return "", fmt.Errorf("docker handler: invalid domain %q", domain)
	}
	vhostName := "100-docker-" + domain + ".vhost"

	composeRel := filepath.Base(strField(src, "compose_path", "compose.yaml"))
	if composeRel == "" || composeRel == "." || composeRel == ".." {
		composeRel = "compose.yaml"
	}
	composeFile := filepath.Join(stackDir, composeRel)
	overrideFile := filepath.Join(stackDir, "compose.override.yaml")

	desired := strings.ToLower(strField(src, "desired_state", "running"))
	if job.Action == "d" || desired == "stopped" {
		_, _ = h.runner.Run(ctx, "docker", "compose", "-p", "rivocp-"+stackName, "-f", composeFile, "down", "--remove-orphans")
		if domain != "" && !h.dryRun {
			_ = os.Remove(filepath.Join(h.NginxSitesEnabled, vhostName))
			if job.Action == "d" {
				_ = os.Remove(filepath.Join(h.NginxSitesAvailable, vhostName))
			}
			reloads.Schedule("nginx")
		}
		if job.Action == "d" && !h.dryRun {
			_ = os.RemoveAll(stackDir)
		}
		return fmt.Sprintf("stopped/removed docker stack %s", stackName), nil
	}

	// 1. Sync from GitHub repository if configured, else write inline compose.yaml
	gitRepo := strings.TrimSpace(strField(src, "git_repo", ""))
	gitBranch := strings.TrimSpace(strField(src, "git_branch", "main"))
	if gitRepo != "" {
		if !strings.HasPrefix(gitRepo, "https://") || strings.ContainsAny(gitRepo, " \t\r\n") {
			return "", fmt.Errorf("docker handler: invalid git_repo URL %q", gitRepo)
		}
		if _, err := os.Stat(filepath.Join(stackDir, ".git")); err == nil {
			if _, err := h.runner.Run(ctx, "git", "-C", stackDir, "fetch", "--depth", "1", "origin", gitBranch); err != nil {
				return "", err
			}
			if _, err := h.runner.Run(ctx, "git", "-C", stackDir, "reset", "--hard", "FETCH_HEAD"); err != nil {
				return "", err
			}
		} else {
			if _, err := h.runner.Run(ctx, "git", "clone", "--depth", "1", "-b", gitBranch, gitRepo, stackDir); err != nil {
				return "", err
			}
		}
	} else {
		yamlBody := strField(src, "compose_yaml", "")
		if strings.TrimSpace(yamlBody) == "" {
			return "", fmt.Errorf("docker handler: compose_yaml is empty for %s", stackName)
		}
		if !h.dryRun {
			if err := os.MkdirAll(stackDir, 0o750); err != nil {
				return "", err
			}
			if err := atomicWriteFile(composeFile, []byte(yamlBody), 0o644); err != nil {
				return "", err
			}
		}
	}

	// 2. Configure Traefik v3 override OR NGINX reverse proxy
	proxyMode := strings.ToLower(strField(src, "proxy_mode", "nginx"))
	port := intField(src, "internal_port", 8080)
	composeArgs := []string{"compose", "-p", "rivocp-" + stackName, "-f", composeFile}

	if proxyMode == "traefik" && domain != "" {
		override := fmt.Sprintf(`# Managed by RivoCP Go Agent (rivocpd) — Traefik v3 Routing
services:
  app:
    networks:
      - traefik
    labels:
      - "traefik.enable=true"
      - "traefik.http.routers.%s.rule=Host(%q)"
      - "traefik.http.routers.%s.entrypoints=websecure"
      - "traefik.http.routers.%s.tls.certresolver=letsencrypt"
      - "traefik.http.services.%s.loadbalancer.server.port=%d"
networks:
  traefik:
    external: true
`, stackName, domain, stackName, stackName, stackName, port)
		if !h.dryRun {
			if err := os.MkdirAll(stackDir, 0o750); err != nil {
				return "", err
			}
			if err := atomicWriteFile(overrideFile, []byte(override), 0o644); err != nil {
				return "", err
			}
		}
		composeArgs = append(composeArgs, "-f", overrideFile)
	} else if proxyMode == "caddy" && domain != "" {
		sslEnabled := boolField(src, "ssl_enabled", true)
		caddyContent := RenderReverseProxyCaddyVhost(domain, port, sslEnabled)
		if !h.dryRun {
			if err := writeCaddySnippet(h.CaddySitesAvailable, h.CaddySitesEnabled, "100-docker-"+stackName+".caddy", caddyContent); err != nil {
				return "", err
			}
		}
		reloads.Schedule("caddy")
	} else if proxyMode == "nginx" && domain != "" {
		sslEnabled := boolField(src, "ssl_enabled", true)
		sslDir := filepath.Join(stackDir, "ssl")
		certFile := filepath.ToSlash(filepath.Join(sslDir, domain+".crt"))
		keyFile := filepath.ToSlash(filepath.Join(sslDir, domain+".key"))
		if sslEnabled {
			if !h.dryRun {
				_ = os.MkdirAll(sslDir, 0o700)
			}
			_, _ = h.runner.Run(ctx, "acme.sh", "--issue", "--server", "letsencrypt", "--keylength", "ec-384", "-w", h.AcmeWebroot, "-d", domain)
			_, _ = h.runner.Run(ctx, "acme.sh", "--install-cert", "-d", domain, "--ecc", "--fullchain-file", certFile, "--key-file", keyFile)
		}
		formatted := formatter.FormatNginx(RenderNodeAppNginxVhost(domain, port, sslEnabled, certFile, keyFile, h.AcmeWebroot))
		if !h.dryRun {
			_ = os.MkdirAll(h.NginxSitesAvailable, 0o755)
			_ = os.MkdirAll(h.NginxSitesEnabled, 0o755)
			availPath := filepath.Join(h.NginxSitesAvailable, vhostName)
			enabledPath := filepath.Join(h.NginxSitesEnabled, vhostName)
			if err := atomicWriteFile(availPath, []byte(formatted), 0o644); err != nil {
				return "", err
			}
			_ = os.Remove(enabledPath)
			if runtime.GOOS == "windows" {
				_ = atomicWriteFile(enabledPath, []byte(formatted), 0o644)
			} else {
				_ = os.Symlink(availPath, enabledPath)
			}
		}
		reloads.Schedule("nginx")
	}

	composeArgs = append(composeArgs, "up", "-d", "--remove-orphans")
	if gitRepo != "" {
		composeArgs = append(composeArgs, "--build")
	}
	if _, err := h.runner.Run(ctx, "docker", composeArgs...); err != nil {
		return "", fmt.Errorf("docker handler: compose up failed for %s: %w", stackName, err)
	}

	return fmt.Sprintf("deployed docker stack %s (proxy=%s, domain=%s)", stackName, proxyMode, domain), nil
}
