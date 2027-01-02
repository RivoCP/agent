package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/RivoCP/agent/internal/datalog"
	"github.com/RivoCP/agent/internal/execsafe"
)

var (
	validDBIdentRe   = regexp.MustCompile(`^[a-zA-Z0-9_]{1,64}$`)
	allowedDBEngines = map[string][]string{
		"mariadb":    {"mariadb-server", "mariadb-client"},
		"mysql":      {"mysql-server", "mysql-client"},
		"postgresql": {"postgresql", "postgresql-contrib"},
		"redis":      {"redis-server"},
		"valkey":     {"valkey-server"},
		"keydb":      {"keydb-server"},
		"dragonfly":  {"dragonfly"},
		"mongodb":    {"mongodb-org"},
	}
	allowedPostgreSQLVersions = map[string]bool{
		"18": true, "17": true, "16": true, "15": true, "distro": true, "": true,
	}
	allowedEngineVersionRe = regexp.MustCompile(`^(distro|latest|\d{1,2}(\.\d{1,2})?)$`)
	allowedMariaDBBranches = map[string]bool{
		"13.0": true, "12.3": true, "12.2": true, "12.1": true,
		"12.0": true, "11.8": true, "11.4": true, "10.11": true,
	}
	allowedDBAdminApps = map[string]struct {
		image string
		port  string
	}{
		"adminer":         {image: "adminer:latest", port: "127.0.0.1:8082:8080"},
		"redis-commander": {image: "rediscommander/redis-commander:latest", port: "127.0.0.1:8083:8081"},
		"mongo-express":   {image: "mongo-express:latest", port: "127.0.0.1:8084:8081"},
		"pgadmin4":        {image: "dpage/pgadmin4:latest", port: "127.0.0.1:8086:80"},
	}
)

// DatabaseOpsHandler handles `rivo_server_operations` (DB engine installer, MariaDB branch switcher,
// DB web admin UIs) and `rivo_database_instances` (multi-engine database provisioning).
type DatabaseOpsHandler struct {
	runner *execsafe.Runner
	dryRun bool
}

func NewDatabaseOpsHandler(runner *execsafe.Runner, dryRun bool) *DatabaseOpsHandler {
	return &DatabaseOpsHandler{runner: runner, dryRun: dryRun}
}

func (h *DatabaseOpsHandler) Tables() []string {
	return []string{"rivo_server_operations", "rivo_database_instances"}
}

func (h *DatabaseOpsHandler) Handle(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	switch job.DBTable {
	case "rivo_server_operations":
		return h.handleServerOperation(ctx, job, reloads)
	case "rivo_database_instances":
		return h.handleDatabaseInstance(ctx, job)
	default:
		return fmt.Sprintf("skipped %s", job.DBTable), nil
	}
}

func (h *DatabaseOpsHandler) handleServerOperation(ctx context.Context, job datalog.Job, reloads *ReloadQueue) (string, error) {
	if job.Action == "d" {
		return "server operation record deleted (no-op)", nil
	}
	src := job.New
	status := strings.ToLower(strField(src, "status", "pending"))
	if status != "pending" && status != "queued" {
		return fmt.Sprintf("server operation status=%s (skipped)", status), nil
	}

	opType := strings.ToLower(strField(src, "operation_type", strField(src, "operation", "")))
	payload := parseJSONMap(strField(src, "payload_json", "{}"))

	switch opType {
	case "db_engine_install":
		engine := strings.ToLower(strField(payload, "engine", ""))
		version := strings.ToLower(strings.TrimSpace(strField(payload, "version", "")))
		pkgs, ok := allowedDBEngines[engine]
		if !ok {
			return "", fmt.Errorf("disallowed database engine: %q", engine)
		}
		if version != "" && !allowedEngineVersionRe.MatchString(version) {
			return "", fmt.Errorf("disallowed database version %q for %s", version, engine)
		}
		installPkgs := append([]string{}, pkgs...)
		if engine == "postgresql" && version != "" && version != "distro" {
			if !allowedPostgreSQLVersions[version] {
				return "", fmt.Errorf("disallowed PostgreSQL version: %q", version)
			}
			installPkgs = []string{"postgresql-" + version, "postgresql-contrib"}
		}
		if _, err := h.runner.Run(ctx, "apt-get", "update", "-qq"); err != nil {
			return "", err
		}
		args := append([]string{"install", "-y", "-qq"}, installPkgs...)
		if _, err := h.runner.Run(ctx, "apt-get", args...); err != nil {
			return "", err
		}
		if version != "" && version != "distro" && version != "latest" {
			return fmt.Sprintf("installed database engine %s %s (%s)", engine, version, strings.Join(installPkgs, ", ")), nil
		}
		return fmt.Sprintf("installed database engine %s (%s)", engine, strings.Join(installPkgs, ", ")), nil

	case "mariadb_switch_version":
		branch := strings.TrimSpace(strField(payload, "version", strField(payload, "branch", "")))
		if !allowedMariaDBBranches[branch] {
			return "", fmt.Errorf("disallowed MariaDB branch: %q", branch)
		}
		if _, err := h.runner.Run(ctx, "apt-get", "update", "-qq"); err != nil {
			return "", err
		}
		if _, err := h.runner.Run(ctx, "apt-get", "install", "-y", "-qq", "mariadb-server", "mariadb-client"); err != nil {
			return "", err
		}
		reloads.Schedule("mariadb")
		return fmt.Sprintf("switched MariaDB to branch %s", branch), nil

	case "db_admin_app_install":
		appSlug := strings.ToLower(strField(payload, "app", strField(payload, "slug", "")))
		spec, ok := allowedDBAdminApps[appSlug]
		if !ok {
			return "", fmt.Errorf("disallowed DB admin app: %q", appSlug)
		}
		containerName := "rivocp-" + appSlug
		_, _ = h.runner.Run(ctx, "docker", "rm", "-f", containerName)
		if _, err := h.runner.Run(ctx, "docker", "run", "-d", "--restart=unless-stopped", "--name", containerName, "-p", spec.port, spec.image); err != nil {
			return "", err
		}
		reloads.Schedule("nginx")
		return fmt.Sprintf("deployed DB admin app %s (%s)", appSlug, spec.image), nil

	case "db_admin_app_uninstall":
		appSlug := strings.ToLower(strField(payload, "app", strField(payload, "slug", "")))
		if _, ok := allowedDBAdminApps[appSlug]; !ok {
			return "", fmt.Errorf("disallowed DB admin app: %q", appSlug)
		}
		if _, err := h.runner.Run(ctx, "docker", "rm", "-f", "rivocp-"+appSlug); err != nil {
			return "", err
		}
		return fmt.Sprintf("removed DB admin app %s", appSlug), nil

	case "web_cache_purge":
		return h.handleWebCachePurge(src, payload)

	case "webmail_switch":
		return h.handleWebmailSwitch(ctx, src, payload, reloads)

	case "webmail_addon":
		return h.handleWebmailAddon(ctx, src, payload, reloads)

	case "mail_quarantine_release", "mail_quarantine_delete":
		return h.handleMailQuarantineOp(ctx, opType, src, payload)

	case "crowdsec_webui_install", "crowdsec_webui_uninstall", "crowdsec_webui_enroll":
		return h.handleCrowdSecWebUiOp(ctx, opType, payload)

	default:
		return fmt.Sprintf("acknowledged server operation %q", opType), nil
	}
}

func (h *DatabaseOpsHandler) handleDatabaseInstance(ctx context.Context, job datalog.Job) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}

	engine := strings.ToLower(strField(src, "engine", "mariadb"))
	dbName := strings.TrimSpace(strField(src, "name", ""))
	user := strings.TrimSpace(strField(src, "username", ""))

	if dbName == "" || !validDBIdentRe.MatchString(dbName) {
		return "", fmt.Errorf("invalid database instance name: %q", dbName)
	}
	if user != "" && !validDBIdentRe.MatchString(user) {
		return "", fmt.Errorf("invalid database username: %q", user)
	}

	switch engine {
	case "mariadb", "mysql":
		bin := "mariadb"
		if job.Action == "d" {
			sql := fmt.Sprintf("DROP DATABASE IF EXISTS `%s`;", dbName)
			if _, err := h.runner.Run(ctx, bin, "-e", sql); err != nil {
				return "", err
			}
			return fmt.Sprintf("dropped %s database %s", engine, dbName), nil
		}
		sql := fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;", dbName)
		if _, err := h.runner.Run(ctx, bin, "-e", sql); err != nil {
			return "", err
		}
		return fmt.Sprintf("provisioned %s database %s", engine, dbName), nil

	case "postgresql":
		if job.Action == "d" {
			sql := fmt.Sprintf("DROP DATABASE IF EXISTS \"%s\";", dbName)
			if _, err := h.runner.Run(ctx, "psql", "-U", "postgres", "-c", sql); err != nil {
				return "", err
			}
			return fmt.Sprintf("dropped postgresql database %s", dbName), nil
		}
		sql := fmt.Sprintf("CREATE DATABASE \"%s\";", dbName)
		if _, err := h.runner.Run(ctx, "psql", "-U", "postgres", "-c", sql); err != nil {
			return "", err
		}
		return fmt.Sprintf("provisioned postgresql database %s", dbName), nil

	case "redis", "valkey", "dragonfly", "keydb":
		cli := "redis-cli"
		if engine == "valkey" {
			cli = "valkey-cli"
		}
		if user != "" && job.Action == "d" {
			if _, err := h.runner.Run(ctx, cli, "ACL", "DELUSER", user); err != nil {
				return "", err
			}
			return fmt.Sprintf("removed %s ACL user %s", engine, user), nil
		}
		if _, err := h.runner.Run(ctx, cli, "PING"); err != nil {
			return "", err
		}
		return fmt.Sprintf("verified %s instance %s", engine, dbName), nil

	case "mongodb":
		js := fmt.Sprintf("db.getSiblingDB(%q).runCommand({ping:1})", dbName)
		if _, err := h.runner.Run(ctx, "mongosh", "--quiet", "--eval", js); err != nil {
			return "", err
		}
		return fmt.Sprintf("verified mongodb database %s", dbName), nil

	default:
		return "", fmt.Errorf("unsupported database instance engine: %q", engine)
	}
}

func parseJSONMap(raw string) map[string]any {
	out := map[string]any{}
	if strings.TrimSpace(raw) == "" {
		return out
	}
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}
