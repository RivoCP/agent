package templates

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var (
	// Support both <tmpl_var name='...'> (vlibTemplate / server/conf/*.master) and {tmpl_var name='...'}.
	tmplVarRe      = regexp.MustCompile(`[<\{]tmpl_var\s+name=['"]([^'"]+)['"][^>\}]*[>\}]`)
	tmplAttrRe     = regexp.MustCompile(`(\w+)\s*=\s*['"]([^'"]*)['"]`)
	tmplIfOpenRe   = regexp.MustCompile(`<tmpl_if\s+((?:[^>'"]|'[^']*'|"[^"]*")*)>`)
	tmplLoopOpenRe = regexp.MustCompile(`<tmpl_loop\s+((?:[^>'"]|'[^']*'|"[^"]*")*)>`)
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

// RenderCustomFile loads a .master override strictly from ConfCustomDir (ignoring legacy stock ConfDir templates).
func (e *Engine) RenderCustomFile(name string, vars map[string]any) (string, bool, error) {
	if e.ConfCustomDir == "" {
		return "", false, nil
	}
	cleanName := filepath.Base(strings.TrimSpace(name))
	if cleanName == "" || cleanName == "." || cleanName == ".." {
		return "", false, nil
	}
	candidate := filepath.Join(e.ConfCustomDir, cleanName)
	info, err := os.Stat(candidate)
	if err != nil || info.IsDir() {
		return "", false, nil
	}
	raw, err := os.ReadFile(candidate)
	if err != nil {
		return "", true, fmt.Errorf("templates: read %s: %w", candidate, err)
	}
	return RenderString(string(raw), vars), true, nil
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

// RenderString evaluates RivoCP/vlibTemplate-compatible nested <tmpl_if>, <tmpl_loop>, and tmpl_var directives.
func RenderString(tpl string, vars map[string]any) string {
	out := tpl

	// 1. Evaluate innermost <tmpl_loop> blocks first (expand []map[string]any or strip empty loops)
	out = evalLoops(out, vars)

	// 2. Evaluate innermost <tmpl_if ...>...</tmpl_if> blocks iteratively (supports arbitrary nesting + op/value + <tmpl_else>)
	out = evalIfBlocks(out, vars)

	// 3. Substitute <tmpl_var name='...'> and {tmpl_var name='...'}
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

func parseAttrs(raw string) map[string]string {
	attrs := make(map[string]string)
	for _, m := range tmplAttrRe.FindAllStringSubmatch(raw, -1) {
		if len(m) >= 3 {
			attrs[strings.ToLower(m[1])] = m[2]
		}
	}
	return attrs
}

func evalLoops(tpl string, vars map[string]any) string {
	out := tpl
	for iter := 0; iter < 64; iter++ {
		closeIdx := strings.Index(out, "</tmpl_loop>")
		if closeIdx < 0 {
			break
		}
		prefix := out[:closeIdx]
		matches := tmplLoopOpenRe.FindAllStringSubmatchIndex(prefix, -1)
		if len(matches) == 0 {
			out = out[:closeIdx] + out[closeIdx+len("</tmpl_loop>"):]
			continue
		}
		last := matches[len(matches)-1]
		openStart, openEnd := last[0], last[1]
		attrs := parseAttrs(prefix[last[2]:last[3]])
		body := prefix[openEnd:]

		var rendered strings.Builder
		if items, ok := vars[attrs["name"]].([]map[string]any); ok {
			for _, item := range items {
				merged := make(map[string]any, len(vars)+len(item))
				for k, v := range vars {
					merged[k] = v
				}
				for k, v := range item {
					merged[k] = v
				}
				rendered.WriteString(RenderString(body, merged))
			}
		}
		out = out[:openStart] + rendered.String() + out[closeIdx+len("</tmpl_loop>"):]
	}
	return out
}

func evalIfBlocks(tpl string, vars map[string]any) string {
	out := tpl
	for iter := 0; iter < 256; iter++ {
		closeIdx := strings.Index(out, "</tmpl_if>")
		if closeIdx < 0 {
			break
		}
		prefix := out[:closeIdx]
		matches := tmplIfOpenRe.FindAllStringSubmatchIndex(prefix, -1)
		if len(matches) == 0 {
			// Strip orphan </tmpl_if>
			out = out[:closeIdx] + out[closeIdx+len("</tmpl_if>"):]
			continue
		}
		last := matches[len(matches)-1]
		openStart, openEnd := last[0], last[1]
		attrs := parseAttrs(prefix[last[2]:last[3]])
		body := prefix[openEnd:]

		thenPart := body
		elsePart := ""
		if elseIdx := strings.Index(body, "<tmpl_else>"); elseIdx >= 0 {
			thenPart = body[:elseIdx]
			elsePart = body[elseIdx+len("<tmpl_else>"):]
		}

		replacement := elsePart
		if evalCondition(vars[attrs["name"]], attrs["op"], attrs["value"]) {
			replacement = thenPart
		}
		out = out[:openStart] + replacement + out[closeIdx+len("</tmpl_if>"):]
	}
	return out
}

func evalCondition(val any, op, target string) bool {
	op = strings.TrimSpace(op)
	if op == "" {
		return isTruthy(val)
	}
	actual := ""
	if val != nil {
		actual = strings.TrimSpace(fmt.Sprintf("%v", val))
	}
	switch op {
	case "==", "=":
		return strings.EqualFold(actual, target)
	case "!=", "<>":
		return !strings.EqualFold(actual, target)
	case ">", "<", ">=", "<=":
		aNum, errA := strconv.ParseFloat(actual, 64)
		tNum, errT := strconv.ParseFloat(target, 64)
		if errA != nil {
			aNum = 0
		}
		if errT != nil {
			tNum = 0
		}
		switch op {
		case ">":
			return aNum > tNum
		case "<":
			return aNum < tNum
		case ">=":
			return aNum >= tNum
		case "<=":
			return aNum <= tNum
		}
	}
	return isTruthy(val)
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

