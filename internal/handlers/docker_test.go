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

func TestDockerHandlerTraefikGitHubAndNginx(t *testing.T) {
	runner := execsafe.NewRunner(true)
	root := t.TempDir()
	h := NewDockerHandler(runner, false)
	h.StacksBaseDir = filepath.Join(root, "stacks")
	h.NginxSitesAvailable = filepath.Join(root, "nginx", "sites-available")
	h.NginxSitesEnabled = filepath.Join(root, "nginx", "sites-enabled")

	// 1. Traefik v3 + GitHub repo deploy
	msg, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_docker_stacks",
		Action:  "i",
		New: map[string]any{
			"stack_name":    "uptime-kuma",
			"domain":        "status.drloki.fun",
			"proxy_mode":    "traefik",
			"internal_port": 3001,
			"git_repo":      "https://github.com/RivoCP/demo-stack.git",
			"git_branch":    "main",
			"desired_state": "running",
		},
	}, NewReloadQueue())
	if err != nil {
		t.Fatalf("DockerHandler traefik failed: %v", err)
	}
	if !strings.Contains(msg, "proxy=traefik") {
		t.Fatalf("unexpected message: %s", msg)
	}

	overrideRaw, err := os.ReadFile(filepath.Join(h.StacksBaseDir, "uptime-kuma", "compose.override.yaml"))
	if err != nil || !strings.Contains(string(overrideRaw), "traefik.http.routers.uptime-kuma.rule=Host") {
		t.Fatalf("expected Traefik v3 override written, err=%v content=%q", err, string(overrideRaw))
	}
	if !hasRecordedCmd(runner.Recorded, "git", "clone") || !hasRecordedCmd(runner.Recorded, "docker", "--build") {
		t.Fatalf("expected git clone & docker compose up --build recorded")
	}

	// 2. Inline compose + NGINX reverse proxy
	reloads := NewReloadQueue()
	if _, err := h.Handle(context.Background(), datalog.Job{
		DBTable: "rivo_docker_stacks",
		Action:  "i",
		New: map[string]any{
			"stack_name":    "hello-nginx",
			"domain":        "hello.drloki.fun",
			"proxy_mode":    "nginx",
			"internal_port": 8085,
			"compose_yaml":  "services:\n  app:\n    image: nginx:alpine\n",
			"ssl_enabled":   "y",
			"desired_state": "running",
		},
	}, reloads); err != nil {
		t.Fatalf("DockerHandler nginx failed: %v", err)
	}
	vhost, err := os.ReadFile(filepath.Join(h.NginxSitesEnabled, "100-docker-hello.drloki.fun.vhost"))
	if err != nil || !strings.Contains(string(vhost), "proxy_pass http://127.0.0.1:8085;") {
		t.Fatalf("expected NGINX proxy vhost, err=%v", err)
	}
}
