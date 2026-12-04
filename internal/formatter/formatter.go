package formatter

import (
	"regexp"
	"strings"
)

var (
	nginxBlockHead  = regexp.MustCompile(`^(server|upstream|location|map|limit_req_zone)\b`)
	apacheCloseTag  = regexp.MustCompile(`^</[A-Za-z][A-Za-z0-9_-]*\s*>$`)
	apacheOpenTag   = regexp.MustCompile(`^<[A-Za-z][A-Za-z0-9_-]*(\s+[^>]*)?>$`)
	apacheAnyOpen   = regexp.MustCompile(`^<[A-Za-z]`)
)

// FormatNginx formats NGINX virtual host configurations with consistent 4-space indentation,
// collapsing blank-line spam while preserving comments and quoted strings verbatim.
func FormatNginx(raw string) string {
	normalized := strings.ReplaceAll(strings.ReplaceAll(raw, "\r\n", "\n"), "\r", "\n")
	normalized = strings.ReplaceAll(normalized, "\t", "    ")
	lines := strings.Split(normalized, "\n")

	var out []string
	indent := 0
	prevBlank := true

	for _, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			if !prevBlank && len(out) > 0 {
				out = append(out, "")
				prevBlank = true
			}
			continue
		}

		leadingCloses := 0
		for leadingCloses < len(trimmed) && trimmed[leadingCloses] == '}' {
			leadingCloses++
		}
		if leadingCloses > 0 {
			indent -= leadingCloses
			if indent < 0 {
				indent = 0
			}
			for len(out) > 0 && out[len(out)-1] == "" {
				out = out[:len(out)-1]
			}
		}

		if !prevBlank && len(out) > 0 && nginxBlockHead.MatchString(trimmed) && !strings.HasSuffix(out[len(out)-1], "{") {
			out = append(out, "")
		}

		out = append(out, strings.Repeat("    ", indent)+trimmed)
		prevBlank = false

		codePart := stripNginxCommentAndQuotes(trimmed)
		opens := strings.Count(codePart, "{")
		closes := strings.Count(codePart, "}") - leadingCloses
		if closes < 0 {
			closes = 0
		}
		indent = indent + opens - closes
		if indent < 0 {
			indent = 0
		}
	}

	return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
}

// FormatApache formats Apache2 virtual host configurations with consistent 4-space block indentation.
func FormatApache(raw string) string {
	normalized := strings.ReplaceAll(strings.ReplaceAll(raw, "\r\n", "\n"), "\r", "\n")
	normalized = strings.ReplaceAll(normalized, "\t", "    ")
	lines := strings.Split(normalized, "\n")

	var out []string
	indent := 0
	prevBlank := true

	for _, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			if !prevBlank && len(out) > 0 {
				out = append(out, "")
				prevBlank = true
			}
			continue
		}

		isClose := apacheCloseTag.MatchString(trimmed)
		isOpen := !isClose && apacheOpenTag.MatchString(trimmed)

		if isClose {
			if indent > 0 {
				indent--
			}
			for len(out) > 0 && out[len(out)-1] == "" {
				out = out[:len(out)-1]
			}
		}

		if isOpen && !prevBlank && len(out) > 0 && !apacheAnyOpen.MatchString(strings.TrimSpace(out[len(out)-1])) {
			out = append(out, "")
		}

		out = append(out, strings.Repeat("    ", indent)+trimmed)
		prevBlank = false

		if isOpen {
			indent++
		}
	}

	return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
}

func stripNginxCommentAndQuotes(line string) string {
	var b strings.Builder
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && (inSingle || inDouble) {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if ch == '#' && !inSingle && !inDouble {
			break
		}
		if !inSingle && !inDouble {
			b.WriteByte(ch)
		}
	}
	return b.String()
}
