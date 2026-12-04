package handlers

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strings"

	"github.com/RivoCP/agent/internal/datalog"
)

var (
	safeSQLIdentRe = regexp.MustCompile(`^[a-zA-Z0-9_]{1,64}$`)
	safeCharsetRe  = regexp.MustCompile(`^[a-zA-Z0-9_]{2,32}$`)
	mysqlHashRe    = regexp.MustCompile(`^\*[0-9A-Fa-f]{40}$`)
)

func (h *SystemHandler) handleDatabase(ctx context.Context, job datalog.Job) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}

	dbName := strings.TrimSpace(strField(src, "database_name", ""))
	if !safeSQLIdentRe.MatchString(dbName) {
		return "", fmt.Errorf("db handler: invalid database_name %q", dbName)
	}

	if job.Action == "d" {
		sql := fmt.Sprintf("DROP DATABASE IF EXISTS `%s`; FLUSH PRIVILEGES;", dbName)
		if _, err := h.runner.Run(ctx, h.DBClientBin, "-e", sql); err != nil {
			return "", fmt.Errorf("db handler: drop database %s failed: %w", dbName, err)
		}
		return fmt.Sprintf("dropped database %s", dbName), nil
	}

	charset := strField(src, "database_charset", "utf8mb4")
	if !safeCharsetRe.MatchString(charset) {
		charset = "utf8mb4"
	}

	var stmts []string
	stmts = append(stmts, fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET %s;", dbName, charset))

	dbUser := strings.TrimSpace(strField(src, "database_user", ""))
	if dbUser != "" {
		if !safeSQLIdentRe.MatchString(dbUser) {
			return "", fmt.Errorf("db handler: invalid database_user %q", dbUser)
		}
		for _, host := range resolveDBHosts(src) {
			stmts = append(stmts, fmt.Sprintf("GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'%s';", dbName, dbUser, host))
		}
	}
	stmts = append(stmts, "FLUSH PRIVILEGES;")

	if _, err := h.runner.Run(ctx, h.DBClientBin, "-e", strings.Join(stmts, " ")); err != nil {
		return "", fmt.Errorf("db handler: provision database %s failed: %w", dbName, err)
	}
	return fmt.Sprintf("provisioned database %s (charset=%s)", dbName, charset), nil
}

func (h *SystemHandler) handleDatabaseUser(ctx context.Context, job datalog.Job) (string, error) {
	src := job.New
	if job.Action == "d" && len(job.Old) > 0 {
		src = job.Old
	}

	dbUser := strings.TrimSpace(strField(src, "database_user", ""))
	if !safeSQLIdentRe.MatchString(dbUser) {
		return "", fmt.Errorf("db user handler: invalid database_user %q", dbUser)
	}

	hosts := resolveDBHosts(src)
	var stmts []string

	if job.Action == "d" {
		for _, host := range hosts {
			stmts = append(stmts, fmt.Sprintf("DROP USER IF EXISTS '%s'@'%s';", dbUser, host))
		}
		stmts = append(stmts, "FLUSH PRIVILEGES;")
		if _, err := h.runner.Run(ctx, h.DBClientBin, "-e", strings.Join(stmts, " ")); err != nil {
			return "", fmt.Errorf("db user handler: drop user %s failed: %w", dbUser, err)
		}
		return fmt.Sprintf("dropped database user %s", dbUser), nil
	}

	pw := strField(src, "database_password", "")
	for _, host := range hosts {
		if mysqlHashRe.MatchString(pw) {
			stmts = append(stmts, fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'%s' IDENTIFIED VIA mysql_native_password USING '%s';", dbUser, host, pw))
			stmts = append(stmts, fmt.Sprintf("ALTER USER '%s'@'%s' IDENTIFIED VIA mysql_native_password USING '%s';", dbUser, host, pw))
		} else if pw != "" {
			escaped := strings.ReplaceAll(pw, "'", "''")
			escaped = strings.ReplaceAll(escaped, "\\", "\\\\")
			stmts = append(stmts, fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'%s' IDENTIFIED BY '%s';", dbUser, host, escaped))
			stmts = append(stmts, fmt.Sprintf("ALTER USER '%s'@'%s' IDENTIFIED BY '%s';", dbUser, host, escaped))
		} else {
			stmts = append(stmts, fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'%s';", dbUser, host))
		}
	}
	stmts = append(stmts, "FLUSH PRIVILEGES;")

	if _, err := h.runner.Run(ctx, h.DBClientBin, "-e", strings.Join(stmts, " ")); err != nil {
		return "", fmt.Errorf("db user handler: provision user %s failed: %w", dbUser, err)
	}
	return fmt.Sprintf("provisioned database user %s (%d host(s))", dbUser, len(hosts)), nil
}

func resolveDBHosts(src map[string]any) []string {
	hosts := []string{"localhost"}
	if !boolField(src, "remote_access", false) {
		return hosts
	}
	raw := strings.TrimSpace(strField(src, "remote_ips", ""))
	if raw == "" {
		return append(hosts, "%")
	}
	for _, item := range strings.Split(raw, ",") {
		ip := strings.TrimSpace(item)
		if ip == "%" || net.ParseIP(ip) != nil {
			hosts = append(hosts, ip)
		}
	}
	return hosts
}
