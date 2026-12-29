package agents

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	maxContextFileBytes  = 128 * 1024
	maxRelatedFiles      = 4
	maxContextRefs       = 16
	contextWindowPadding = 6
)

// ContextReference points to a verified relative file path and 1-based line number.
type ContextReference struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Symbol string `json:"symbol"`
	Kind   string `json:"kind"` // import | call | source | sink | sanitizer
}

// CodeContextSnapshot captures bounded, redacted AST and cross-file relations for one finding.
type CodeContextSnapshot struct {
	Language              string             `json:"language"`
	EnclosingFunction     string             `json:"enclosing_function,omitempty"`
	Imports               []string           `json:"imports,omitempty"`
	CallSites             []ContextReference `json:"call_sites,omitempty"`
	Sources               []ContextReference `json:"sources,omitempty"`
	Sinks                 []ContextReference `json:"sinks,omitempty"`
	Sanitizers            []ContextReference `json:"sanitizers,omitempty"`
	ContextWindowRedacted string             `json:"context_window_redacted,omitempty"`
	RelatedFiles          []string           `json:"related_files,omitempty"`
	ContextComplete       bool               `json:"context_complete"`
	MissingReason         string             `json:"missing_reason,omitempty"`
}

var (
	reSourcePattern    = regexp.MustCompile(`(?i)(r\.URL\.Query|r\.FormValue|r\.PostForm|chi\.URLParam|req\.query|req\.body|req\.params|request\.args|request\.form|request\.get_json|os\.Getenv|process\.env)`)
	reSinkPattern      = regexp.MustCompile(`(?i)(QueryContext|ExecContext|db\.Query|db\.Exec|exec\.Command|os\.Open|os\.ReadFile|http\.Get|innerHTML|dangerouslySetInnerHTML|eval\(|subprocess\.(Popen|run|call)|os\.system)`)
	reSanitizerPattern = regexp.MustCompile(`(?i)(html\.EscapeString|filepath\.Clean|url\.QueryEscape|DOMPurify|shlex\.quote|NormalizeUUID|Validate[A-Z]\w*|\$[0-9]+|strconv\.Atoi)`)
	reJSImport         = regexp.MustCompile(`(?m)^\s*import\s+.*?\s+from\s+['"]([^'"]+)['"]`)
	rePyImport         = regexp.MustCompile(`(?m)^\s*(?:from\s+([A-Za-z0-9_.]+)\s+import|import\s+([A-Za-z0-9_.]+))`)
	reFuncHeader       = regexp.MustCompile(`^\s*(?:export\s+)?(?:async\s+)?(?:function\s+([A-Za-z0-9_$]+)|def\s+([A-Za-z0-9_]+))`)
)

// ExtractBoundedCodeContext extracts read-only, redacted AST/line context and limited cross-file
// relations strictly confined inside repoDir (never follows symlinks, never leaks secrets).
func ExtractBoundedCodeContext(repoDir, rawRelPath string, lineStart, lineEnd int, analyzer string) CodeContextSnapshot {
	relPath, err := validateAuditRelPath(rawRelPath)
	if err != nil {
		return CodeContextSnapshot{ContextComplete: false, MissingReason: "invalid_file_path"}
	}
	root := filepath.Clean(strings.TrimSpace(repoDir))
	if root == "" {
		return CodeContextSnapshot{ContextComplete: false, MissingReason: "repo_dir_unavailable"}
	}
	fullPath := filepath.Join(root, filepath.FromSlash(relPath))
	st, err := os.Lstat(fullPath)
	if err != nil || !st.Mode().IsRegular() {
		return CodeContextSnapshot{ContextComplete: false, MissingReason: "file_missing_or_symlink"}
	}
	raw, err := readBoundedContextFile(fullPath)
	if err != nil {
		return CodeContextSnapshot{ContextComplete: false, MissingReason: "file_unreadable"}
	}
	content := string(raw)
	lines := strings.Split(content, "\n")
	if lineStart < 1 || lineStart > len(lines) {
		return CodeContextSnapshot{ContextComplete: false, MissingReason: "line_out_of_range"}
	}
	if lineEnd < lineStart {
		lineEnd = lineStart
	}
	if lineEnd > len(lines) {
		lineEnd = len(lines)
	}

	snap := CodeContextSnapshot{
		Language:        detectCodeLanguage(relPath),
		ContextComplete: true,
	}
	if strings.EqualFold(strings.TrimSpace(analyzer), "gitleaks") {
		snap.ContextWindowRedacted = "[REDACTED_SECRET]"
	} else {
		winStart := lineStart - contextWindowPadding
		if winStart < 1 {
			winStart = 1
		}
		winEnd := lineEnd + contextWindowPadding
		if winEnd > len(lines) {
			winEnd = len(lines)
		}
		var b strings.Builder
		for i := winStart; i <= winEnd; i++ {
			b.WriteString(redactSourceSnippet(lines[i-1]))
			if i < winEnd {
				b.WriteByte('\n')
			}
		}
		snap.ContextWindowRedacted = b.String()
	}

	if snap.Language == "go" {
		enrichGoASTContext(&snap, root, relPath, content, lineStart, lineEnd)
	} else {
		enrichLineBasedContext(&snap, root, relPath, lines, lineStart)
	}
	return snap
}

// VerifyRepoLineRange verifies against the actual local repository snapshot that rawRelPath is a
// safe non-symlink regular file inside repoDir and that 1 <= lineStart <= lineEnd <= lineCount.
func VerifyRepoLineRange(repoDir, rawRelPath string, lineStart, lineEnd int) bool {
	if lineStart < 1 || lineEnd < lineStart {
		return false
	}
	relPath, err := validateAuditRelPath(rawRelPath)
	if err != nil {
		return false
	}
	root := filepath.Clean(strings.TrimSpace(repoDir))
	if root == "" {
		return false
	}
	fullPath := filepath.Join(root, filepath.FromSlash(relPath))
	st, err := os.Lstat(fullPath)
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	raw, err := readBoundedContextFile(fullPath)
	if err != nil {
		return false
	}
	totalLines := strings.Count(string(raw), "\n") + 1
	return lineEnd <= totalLines
}

func readBoundedContextFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- validated regular file inside repoDir
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, maxContextFileBytes))
}

func detectCodeLanguage(relPath string) string {
	switch strings.ToLower(filepath.Ext(relPath)) {
	case ".go":
		return "go"
	case ".ts", ".tsx", ".js", ".jsx", ".mjs":
		return "typescript"
	case ".py":
		return "python"
	default:
		return "text"
	}
}

func enrichGoASTContext(snap *CodeContextSnapshot, repoRoot, relPath, src string, lineStart, lineEnd int) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relPath, src, parser.SkipObjectResolution)
	if err != nil {
		snap.ContextComplete = false
		snap.MissingReason = "go_ast_parse_failed"
		return
	}
	for _, imp := range file.Imports {
		val := strings.Trim(imp.Path.Value, `"`)
		if val != "" && len(snap.Imports) < maxContextRefs {
			snap.Imports = append(snap.Imports, val)
		}
	}

	var calledSymbols []string
	seenCalls := map[string]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		pos := fset.Position(n.Pos())
		end := fset.Position(n.End())
		if fd, ok := n.(*ast.FuncDecl); ok && pos.Line <= lineStart && end.Line >= lineEnd {
			snap.EnclosingFunction = fd.Name.Name
		}
		if call, ok := n.(*ast.CallExpr); ok {
			sym := formatCallExprName(call.Fun)
			if sym == "" {
				return true
			}
			if len(snap.CallSites) < maxContextRefs {
				snap.CallSites = append(snap.CallSites, ContextReference{File: relPath, Line: pos.Line, Symbol: sym, Kind: "call"})
			}
			if !seenCalls[sym] {
				seenCalls[sym] = true
				calledSymbols = append(calledSymbols, sym)
			}
			classifySymbol(snap, relPath, pos.Line, sym)
		}
		return true
	})

	lines := strings.Split(src, "\n")
	for i, l := range lines {
		classifyLine(snap, relPath, i+1, l)
	}

	// Bounded cross-file lookup: inspect up to maxRelatedFiles sibling .go files in same directory
	// for definitions of functions called in the finding file.
	dir := filepath.Dir(filepath.Join(repoRoot, filepath.FromSlash(relPath)))
	entries, err := os.ReadDir(dir)
	if err != nil || len(calledSymbols) == 0 {
		return
	}
	checked := 0
	for _, e := range entries {
		if checked >= maxRelatedFiles || e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		candFull := filepath.Join(dir, name)
		candRel, rErr := filepath.Rel(repoRoot, candFull)
		if rErr != nil || filepath.ToSlash(candRel) == relPath {
			continue
		}
		candRaw, rErr := readBoundedContextFile(candFull)
		if rErr != nil {
			continue
		}
		checked++
		candRelSlash := filepath.ToSlash(candRel)
		candFset := token.NewFileSet()
		candFile, pErr := parser.ParseFile(candFset, candRelSlash, string(candRaw), parser.SkipObjectResolution)
		if pErr != nil {
			continue
		}
		matched := false
		for _, decl := range candFile.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			for _, sym := range calledSymbols {
				if fd.Name.Name == sym {
					matched = true
					ln := candFset.Position(fd.Pos()).Line
					classifySymbol(snap, candRelSlash, ln, fd.Name.Name)
					for _, s := range strings.Split(string(candRaw), "\n") {
						if reSanitizerPattern.MatchString(s) && len(snap.Sanitizers) < maxContextRefs {
							snap.Sanitizers = append(snap.Sanitizers, ContextReference{File: candRelSlash, Line: ln, Symbol: redactSourceSnippet(strings.TrimSpace(s)), Kind: "sanitizer"})
							break
						}
					}
				}
			}
		}
		if matched {
			snap.RelatedFiles = append(snap.RelatedFiles, candRelSlash)
		}
	}
}

func formatCallExprName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		if x, ok := e.X.(*ast.Ident); ok {
			return x.Name + "." + e.Sel.Name
		}
		return e.Sel.Name
	default:
		return ""
	}
}

func enrichLineBasedContext(snap *CodeContextSnapshot, repoRoot, relPath string, lines []string, lineStart int) {
	content := strings.Join(lines, "\n")
	for i := lineStart - 1; i >= 0; i-- {
		if m := reFuncHeader.FindStringSubmatch(lines[i]); len(m) >= 3 {
			if m[1] != "" {
				snap.EnclosingFunction = m[1]
			} else {
				snap.EnclosingFunction = m[2]
			}
			break
		}
	}
	if snap.Language == "typescript" {
		for _, m := range reJSImport.FindAllStringSubmatch(content, maxContextRefs) {
			snap.Imports = append(snap.Imports, m[1])
		}
	} else if snap.Language == "python" {
		for _, m := range rePyImport.FindAllStringSubmatch(content, maxContextRefs) {
			imp := m[1]
			if imp == "" {
				imp = m[2]
			}
			snap.Imports = append(snap.Imports, imp)
		}
	}
	for i, l := range lines {
		classifyLine(snap, relPath, i+1, l)
	}
	// Resolve relative imports for JS/TS within repoRoot (bounded, non-symlink).
	checked := 0
	for _, imp := range snap.Imports {
		if checked >= maxRelatedFiles || !strings.HasPrefix(imp, ".") {
			continue
		}
		base := filepath.Join(filepath.Dir(filepath.Join(repoRoot, filepath.FromSlash(relPath))), filepath.FromSlash(imp))
		for _, ext := range []string{"", ".ts", ".js", ".tsx", ".py"} {
			cand := base + ext
			if !strings.HasPrefix(cand, repoRoot+string(filepath.Separator)) {
				continue
			}
			if st, err := os.Lstat(cand); err == nil && st.Mode().IsRegular() {
				rel, _ := filepath.Rel(repoRoot, cand)
				snap.RelatedFiles = append(snap.RelatedFiles, filepath.ToSlash(rel))
				checked++
				break
			}
		}
	}
}

func classifySymbol(snap *CodeContextSnapshot, file string, line int, sym string) {
	if reSourcePattern.MatchString(sym) && len(snap.Sources) < maxContextRefs {
		snap.Sources = append(snap.Sources, ContextReference{File: file, Line: line, Symbol: sym, Kind: "source"})
	}
	if reSinkPattern.MatchString(sym) && len(snap.Sinks) < maxContextRefs {
		snap.Sinks = append(snap.Sinks, ContextReference{File: file, Line: line, Symbol: sym, Kind: "sink"})
	}
	if reSanitizerPattern.MatchString(sym) && len(snap.Sanitizers) < maxContextRefs {
		snap.Sanitizers = append(snap.Sanitizers, ContextReference{File: file, Line: line, Symbol: sym, Kind: "sanitizer"})
	}
}

func classifyLine(snap *CodeContextSnapshot, file string, line int, rawLine string) {
	trimmed := strings.TrimSpace(rawLine)
	if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") {
		return
	}
	if m := reSourcePattern.FindString(trimmed); m != "" && len(snap.Sources) < maxContextRefs {
		snap.Sources = append(snap.Sources, ContextReference{File: file, Line: line, Symbol: m, Kind: "source"})
	}
	if m := reSinkPattern.FindString(trimmed); m != "" && len(snap.Sinks) < maxContextRefs {
		snap.Sinks = append(snap.Sinks, ContextReference{File: file, Line: line, Symbol: m, Kind: "sink"})
	}
	if m := reSanitizerPattern.FindString(trimmed); m != "" && len(snap.Sanitizers) < maxContextRefs {
		snap.Sanitizers = append(snap.Sanitizers, ContextReference{File: file, Line: line, Symbol: m, Kind: "sanitizer"})
	}
}
