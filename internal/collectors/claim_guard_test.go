package collectors_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// claimTerms are the AGENTS.md claim-discipline terms plus the overclaims the
// 2026-12 review found in finding text (malware, injected, attacker). Each
// needs an observation that supports that exact claim; list membership,
// syntax, configuration, or a socket snapshot does not.
var claimTerms = regexp.MustCompile(`(?i)\b(downloaded|fetched|spawned|loaded|executed successfully|outbound|c2|exfiltrat\w*|persistence established|payloads?|malicious|malware|injected|attacker\w*)\b`)

// claimNegation accepts text that uses a claim term only to say the
// observation does not establish it, e.g. "does not establish malicious use".
var claimNegation = regexp.MustCompile(`(?i)\b(does not|do not|cannot|not)\b[^.]*\b(establish|prove|show|mean)\w*|\bnot packed malware\b`)

// claimAllowlist names finding text that states a documented fact rather
// than a claim about this endpoint, keyed by file and a fragment of the text.
var claimAllowlist = map[string]string{
	// Documented Windows behavior: hosts-file entries populate the DNS cache.
	"dns/scanner_windows.go|Hosts-file entries are loaded into the cache": "documented OS behavior",
	// Describes how Excel treats the add-in format, not an observed load.
	"attackvec/scanner.go|XLL add-ins execute arbitrary code when loaded by Excel": "file-format behavior",
}

// findingBuilders are calls whose string arguments become finding text.
var findingBuilders = map[string]bool{"NewFinding": true, "mk": true}

// findingTextFields are Finding fields that reach the report as prose.
var findingTextFields = map[string]bool{"Title": true, "Description": true, "Remediation": true}

// TestFindingTextFollowsClaimDiscipline keeps report-facing finding text free
// of unsupported claims such as "malicious", "payload" or "C2".
func TestFindingTextFollowsClaimDiscipline(t *testing.T) {
	checked := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(path)
		check := func(text string) {
			checked++
			if !claimTerms.MatchString(text) || claimNegation.MatchString(text) {
				return
			}
			for key := range claimAllowlist {
				file, fragment, _ := strings.Cut(key, "|")
				if file == rel && strings.Contains(text, fragment) {
					return
				}
			}
			t.Errorf("%s: finding text makes an unsupported claim (%q): %q", rel, claimTerms.FindString(text), text)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.CallExpr:
				if findingBuilders[calleeName(node.Fun)] {
					for _, arg := range node.Args {
						forEachStringLiteral(arg, check)
					}
				}
			case *ast.AssignStmt:
				for i, lhs := range node.Lhs {
					if sel, ok := lhs.(*ast.SelectorExpr); ok && findingTextFields[sel.Sel.Name] && i < len(node.Rhs) {
						forEachStringLiteral(node.Rhs[i], check)
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 100 {
		t.Fatalf("checked only %d finding text literals; the guard is not seeing collector code", checked)
	}
}

func calleeName(fun ast.Expr) string {
	switch f := fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

// forEachStringLiteral visits every string literal in expr, including those
// inside fmt.Sprintf arguments and concatenations. Adjacent concatenated
// literals are joined so a sentence split across lines is checked whole.
func forEachStringLiteral(expr ast.Expr, visit func(string)) {
	if joined, ok := concatenatedLiteral(expr); ok {
		visit(joined)
		return
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		if inner, ok := n.(ast.Expr); ok && inner != expr {
			if joined, ok := concatenatedLiteral(inner); ok {
				visit(joined)
				return false
			}
		}
		return true
	})
}

func concatenatedLiteral(expr ast.Expr) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(e.Value)
		return s, err == nil
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		left, okLeft := concatenatedLiteral(e.X)
		right, okRight := concatenatedLiteral(e.Y)
		if okLeft && okRight {
			return left + right, true
		}
	case *ast.ParenExpr:
		return concatenatedLiteral(e.X)
	}
	return "", false
}
