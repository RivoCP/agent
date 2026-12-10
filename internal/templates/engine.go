package templates

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	// Support both <tmpl_var name='...'> (vlibTemplate / server/conf/*.master) and {tmpl_var name='...'}.
	tmplVarRe = regexp.MustCompile(`[<\{]tmpl_var\s+name=['"]([^'"]+)['"]\s*/?[>\}]`)
	tmplIfRe  = regexp.MustCompile(`(?s)<tmpl_if\s+name=['"]([^'"]+)['"]>(.*?)(?:<tmpl_else>(.*?))?</tmpl_if>`)
)

// Engine resolves RivoCP .master templates with full conf-custom override precedence:
// 1) <ConfCustomDir>/<name>
// 2) <ConfDir>/<name>
// 3) fallback renderer if no file exists on disk.
type Engine struct {
	ConfDir       string
	ConfCustomDir string
}

func NewEngine(confDir, confCustomDir string) *Engine {
	return &Engine{
		ConfDir:       confDir,
		ConfCustomDir: confCustomDir,
	}
}

// ResolvePath returns the winning template file path (conf-custom first, then conf).
func (e *Engine) ResolvePath(name string) (string, bool) {
	cleanName := filepath.Base(strings.TrimSpace(name))
	if cleanName == "" || cleanName == "." || cleanName == ".." {
		return "", false
	}
	for _, dir := range []string{e.ConfCustomDir, e.ConfDir} {
		if dir == "" {
			continue
		}
		candidate := filepath.Join(dir, cleanName)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, true
		}
	}
	return "", false
}

// RenderFile loads a .master template (preferring conf-custom) and evaluates tmpl_if & tmpl_var.
func (e *Engine) RenderFile(name string, vars map[string]any) (string, bool, error) {
	path, ok := e.ResolvePath(name)
	if !ok {
		return "", false, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", true, fmt.Errorf("templates: read %s: %w", path, err)
	}
	return RenderString(string(raw), vars), true, nil
}

// RenderString evaluates RivoCP/vlibTemplate-compatible <tmpl_if> and {tmpl_var} directives.
func RenderString(tpl string, vars map[string]any) string {
	out := tpl
	// Iteratively evaluate nested <tmpl_if> blocks (up to 8 levels)
	for i := 0; i < 8; i++ {
		next := tmplIfRe.ReplaceAllStringFunc(out, func(match string) string {
			sub := tmplIfRe.FindStringSubmatch(match)
			if len(sub) < 3 {
				return ""
			}
			key := sub[1]
			if isTruthy(vars[key]) {
				return sub[2]
			}
			if len(sub) >= 4 {
				return sub[3]
			}
			return ""
		})
		if next == out {
			break
		}
		out = next
	}

	// Substitute {tmpl_var name='...'}
	out = tmplVarRe.ReplaceAllStringFunc(out, func(match string) string {
		sub := tmplVarRe.FindStringSubmatch(match)
		if len(sub) < 2 {
			return ""
		}
		v, ok := vars[sub[1]]
		if !ok || v == nil {
			return ""
		}
		return fmt.Sprintf("%v", v)
	})
	return out
}

func isTruthy(v any) bool {
	if v == nil {
		return false
	}
	switch tv := v.(type) {
	case bool:
		return tv
	case string:
		s := strings.ToLower(strings.TrimSpace(tv))
		return s != "" && s != "0" && s != "n" && s != "no" && s != "false"
	case int:
		return tv != 0
	case int64:
		return tv != 0
	case float64:
		return tv != 0
	default:
		return true
	}
}

