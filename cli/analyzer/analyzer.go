package analyzer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type parsedFile struct {
	relPath string
	absPath string
	src     []byte
	fset    *token.FileSet
	astFile *ast.File
}

type pkgContext struct {
	dir              string
	modulePath       string
	isRealm          bool
	files            []*parsedFile
	pkgVars          map[string]ast.Expr // var name -> type expr (may be nil)
	pkgVarIsColl     map[string]bool     // true if slice or map
	pkgVarIsTree     map[string]bool     // true if avl.Tree
	pkgNonZeroConsts map[string]bool     // const name provably non-zero
	extRealmImports  map[string]string   // local import alias -> import path
	hasRender        bool
	helperChecksOS   map[string]bool // package helpers calling OriginSend
}

// ScanPath analyzes a .gno file or directory recursively and returns a deterministic Report.
func ScanPath(target string) (*Report, error) {
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return nil, fmt.Errorf("resolve path: %w", err)
	}
	info, err := os.Stat(absTarget)
	if err != nil {
		return nil, fmt.Errorf("stat target: %w", err)
	}

	var gnoPaths []string
	var extraModPaths []string

	if !info.IsDir() {
		if !strings.HasSuffix(absTarget, ".gno") {
			return nil, fmt.Errorf("target file must have .gno extension: %s", target)
		}
		gnoPaths = append(gnoPaths, absTarget)
		modCandidate := filepath.Join(filepath.Dir(absTarget), "gnomod.toml")
		if _, err := os.Stat(modCandidate); err == nil {
			extraModPaths = append(extraModPaths, modCandidate)
		}
	} else {
		err = filepath.WalkDir(absTarget, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if strings.HasPrefix(name, ".") || name == "node_modules" || name == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			base := d.Name()
			if base == "gnomod.toml" {
				extraModPaths = append(extraModPaths, p)
				return nil
			}
			if strings.HasSuffix(base, ".gno") &&
				!strings.HasSuffix(base, "_test.gno") &&
				!strings.HasSuffix(base, "_filetest.gno") {
				gnoPaths = append(gnoPaths, p)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walk directory: %w", err)
		}
	}

	sort.Strings(gnoPaths)
	sort.Strings(extraModPaths)

	baseDir := absTarget
	if !info.IsDir() {
		baseDir = filepath.Dir(absTarget)
	}

	hasher := sha256.New()
	var totalSourceBytes int64
	var allASTFiles []*ast.File
	var parseErrors []string

	pkgMap := make(map[string]*pkgContext)
	modPathsByDir := make(map[string]string)

	for _, mp := range extraModPaths {
		data, rerr := os.ReadFile(mp)
		if rerr != nil {
			continue
		}
		rel, _ := filepath.Rel(baseDir, mp)
		rel = filepath.ToSlash(rel)
		hasher.Write([]byte(rel))
		hasher.Write([]byte{0})
		hasher.Write(data)
		hasher.Write([]byte{0})
		totalSourceBytes += int64(len(data))
		if mod := parseGnoModPath(string(data)); mod != "" {
			modPathsByDir[filepath.Dir(mp)] = mod
		}
	}

	for _, gp := range gnoPaths {
		data, rerr := os.ReadFile(gp)
		if rerr != nil {
			return nil, fmt.Errorf("read %s: %w", gp, rerr)
		}
		rel, _ := filepath.Rel(baseDir, gp)
		rel = filepath.ToSlash(rel)
		hasher.Write([]byte(rel))
		hasher.Write([]byte{0})
		hasher.Write(data)
		hasher.Write([]byte{0})
		totalSourceBytes += int64(len(data))

		fset := token.NewFileSet()
		af, perr := parser.ParseFile(fset, rel, data, parser.ParseComments)
		if perr != nil {
			parseErrors = append(parseErrors, fmt.Sprintf("%s: %v", rel, perr))
			continue
		}
		allASTFiles = append(allASTFiles, af)

		dir := filepath.Dir(gp)
		pc, ok := pkgMap[dir]
		if !ok {
			mod := modPathsByDir[dir]
			pc = &pkgContext{
				dir:              dir,
				modulePath:       mod,
				pkgVars:          make(map[string]ast.Expr),
				pkgVarIsColl:     make(map[string]bool),
				pkgVarIsTree:     make(map[string]bool),
				pkgNonZeroConsts: make(map[string]bool),
				extRealmImports:  make(map[string]string),
				helperChecksOS:   make(map[string]bool),
			}
			pkgMap[dir] = pc
		}
		pc.files = append(pc.files, &parsedFile{
			relPath: rel,
			absPath: gp,
			src:     data,
			fset:    fset,
			astFile: af,
		})
	}

	// Deterministic package iteration order.
	pkgDirs := make([]string, 0, len(pkgMap))
	for d := range pkgMap {
		pkgDirs = append(pkgDirs, d)
	}
	sort.Strings(pkgDirs)

	var findings []Finding
	primaryModule := ""
	for _, d := range pkgDirs {
		pc := pkgMap[d]
		preparePackage(pc)
		if primaryModule == "" && pc.modulePath != "" {
			primaryModule = pc.modulePath
		}
		if pc.isRealm && pc.modulePath != "" {
			primaryModule = pc.modulePath
		}
		findings = append(findings, analyzePackage(pc)...)
	}

	storage := EstimateStorage(totalSourceBytes, allASTFiles)
	if storage.SourceBytes > 100_000 {
		findings = append(findings, Finding{
			RuleID:      "CC-006",
			RuleName:    ruleName("CC-006"),
			Severity:    SeverityMedium,
			File:        ".",
			Line:        1,
			Column:      1,
			Message:     fmt.Sprintf("Source footprint is %d bytes (~%s Onyx deploy deposit at 100 ugnot/byte); consider splitting pure helpers into a package.", storage.SourceBytes, storage.DeployDepositGNOT),
			Remediation: "Trim unused code or move pure logic to a reusable gno.land/p/ package to stay within deployment deposit budgets.",
		})
	}

	sortFindings(findings)

	counts := SeverityCounts{}
	for _, f := range findings {
		switch f.Severity {
		case SeverityCritical:
			counts.Critical++
		case SeverityHigh:
			counts.High++
		case SeverityMedium:
			counts.Medium++
		case SeverityLow:
			counts.Low++
		case SeverityInfo:
			counts.Info++
		}
	}

	sourceHash := hex.EncodeToString(hasher.Sum(nil))
	report := &Report{
		ToolVersion:  ToolVersion,
		Target:       target,
		ModulePath:   primaryModule,
		FilesScanned: len(allASTFiles),
		SourceHash:   sourceHash,
		Grade:        counts.Grade(),
		Counts:       counts,
		Storage:      storage,
		Findings:     findings,
		ParseErrors:  parseErrors,
	}
	report.ReportHash = computeReportHash(report)
	return report, nil
}

// ScanSource analyzes a single in-memory .gno source string (used by MCP/tests).
func ScanSource(filename, modulePath, src string) (*Report, error) {
	fset := token.NewFileSet()
	af, err := parser.ParseFile(fset, filename, []byte(src), parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", filename, err)
	}
	pc := &pkgContext{
		dir:              filepath.Dir(filename),
		modulePath:       modulePath,
		pkgVars:          make(map[string]ast.Expr),
		pkgVarIsColl:     make(map[string]bool),
		pkgVarIsTree:     make(map[string]bool),
		pkgNonZeroConsts: make(map[string]bool),
		extRealmImports:  make(map[string]string),
		helperChecksOS:   make(map[string]bool),
		files: []*parsedFile{{
			relPath: filename,
			src:     []byte(src),
			fset:    fset,
			astFile: af,
		}},
	}
	preparePackage(pc)
	findings := analyzePackage(pc)
	sortFindings(findings)

	counts := SeverityCounts{}
	for _, f := range findings {
		switch f.Severity {
		case SeverityCritical:
			counts.Critical++
		case SeverityHigh:
			counts.High++
		case SeverityMedium:
			counts.Medium++
		case SeverityLow:
			counts.Low++
		case SeverityInfo:
			counts.Info++
		}
	}

	sum := sha256.Sum256([]byte(filename + "\x00" + src))
	storage := EstimateStorage(int64(len(src)), []*ast.File{af})
	report := &Report{
		ToolVersion:  ToolVersion,
		Target:       filename,
		ModulePath:   modulePath,
		FilesScanned: 1,
		SourceHash:   hex.EncodeToString(sum[:]),
		Grade:        counts.Grade(),
		Counts:       counts,
		Storage:      storage,
		Findings:     findings,
	}
	report.ReportHash = computeReportHash(report)
	return report, nil
}

func computeReportHash(r *Report) string {
	type canonical struct {
		ToolVersion string         `json:"tool_version"`
		ModulePath  string         `json:"module_path"`
		SourceHash  string         `json:"source_hash"`
		Grade       string         `json:"grade"`
		Counts      SeverityCounts `json:"counts"`
		Findings    []Finding      `json:"findings"`
	}
	b, _ := json.Marshal(canonical{
		ToolVersion: r.ToolVersion,
		ModulePath:  r.ModulePath,
		SourceHash:  r.SourceHash,
		Grade:       r.Grade,
		Counts:      r.Counts,
		Findings:    r.Findings,
	})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func parseGnoModPath(content string) string {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "module") {
			parts := strings.SplitN(line, "=", 2)
			if len(parts) == 2 {
				return strings.Trim(strings.TrimSpace(parts[1]), `"`)
			}
		}
	}
	return ""
}

func preparePackage(pc *pkgContext) {
	if strings.Contains(pc.modulePath, "/r/") {
		pc.isRealm = true
	} else if strings.Contains(pc.modulePath, "/p/") {
		pc.isRealm = false
	} else {
		slashed := filepath.ToSlash(pc.dir)
		if strings.Contains(slashed, "/r/") || strings.HasSuffix(slashed, "/r") {
			pc.isRealm = true
		}
	}

	realmImportHint := false
	for _, pf := range pc.files {
		for _, imp := range pf.astFile.Imports {
			impPath := strings.Trim(imp.Path.Value, `"`)
			if impPath == "chain/banker" || impPath == "chain/runtime" || impPath == "chain/runtime/unsafe" || impPath == "std" {
				realmImportHint = true
			}
			if strings.HasPrefix(impPath, "gno.land/r/") {
				alias := ""
				if imp.Name != nil {
					alias = imp.Name.Name
				} else {
					segs := strings.Split(impPath, "/")
					alias = segs[len(segs)-1]
				}
				pc.extRealmImports[alias] = impPath
			}
		}

		for _, decl := range pf.astFile.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				if d.Tok == token.CONST {
					for _, spec := range d.Specs {
						vs, ok := spec.(*ast.ValueSpec)
						if !ok {
							continue
						}
						for i, name := range vs.Names {
							if name.Name == "_" || i >= len(vs.Values) {
								continue
							}
							if exprIsNonZeroIntConst(vs.Values[i]) {
								pc.pkgNonZeroConsts[name.Name] = true
							}
						}
					}
					continue
				}
				if d.Tok != token.VAR {
					continue
				}
				for _, spec := range d.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, name := range vs.Names {
						if name.Name == "_" {
							continue
						}
						pc.pkgVars[name.Name] = vs.Type
						if typeExprIsAVLTree(vs.Type) || (i < len(vs.Values) && exprIsAVLTreeInit(vs.Values[i])) {
							pc.pkgVarIsTree[name.Name] = true
						}
						if typeExprIsMapOrSlice(vs.Type) || (i < len(vs.Values) && exprIsMapOrSliceInit(vs.Values[i])) {
							pc.pkgVarIsColl[name.Name] = true
						}
					}
				}
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name.Name == "Render" && isRenderSignature(d) {
					pc.hasRender = true
				}
				if d.Recv == nil && d.Body != nil && funcCallsOriginSend(d.Body) {
					pc.helperChecksOS[d.Name.Name] = true
				}
			}
		}
	}

	// If modulePath didn't specify /p/ or /r/, infer realm when chain/banker or runtime is imported or Render exists.
	if pc.modulePath == "" && !strings.Contains(filepath.ToSlash(pc.dir), "/p/") {
		if realmImportHint || pc.hasRender {
			pc.isRealm = true
		}
	}
}

func isRenderSignature(fn *ast.FuncDecl) bool {
	if fn.Type.Params == nil || fn.Type.Results == nil {
		return false
	}
	if len(fn.Type.Params.List) != 1 || len(fn.Type.Results.List) != 1 {
		return false
	}
	return exprString(fn.Type.Params.List[0].Type) == "string" &&
		exprString(fn.Type.Results.List[0].Type) == "string"
}

func analyzePackage(pc *pkgContext) []Finding {
	var findings []Finding

	if pc.isRealm && !pc.hasRender && len(pc.files) > 0 {
		findings = append(findings, Finding{
			RuleID:      "CC-008",
			RuleName:    ruleName("CC-008"),
			Severity:    SeverityLow,
			File:        pc.files[0].relPath,
			Line:        1,
			Column:      1,
			Message:     "Realm package does not define `Render(path string) string` for gnoweb inspection.",
			Remediation: "Add `func Render(path string) string` and escape all user-supplied fields with `sanitize.InlineText` or `sanitize.TableCell`.",
		})
	}

	for _, pf := range pc.files {
		for _, decl := range pf.astFile.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}

			findings = append(findings, checkCC001(pc, pf, fn)...)
			findings = append(findings, checkCC002(pf, fn)...)
			findings = append(findings, checkCC003(pc, pf, fn)...)
			findings = append(findings, checkCC004(pc, pf, fn)...)
			findings = append(findings, checkCC005(pc, pf, fn)...)
			findings = append(findings, checkCC006(pc, pf, fn)...)
			findings = append(findings, checkCC007(pc, pf, fn)...)
			findings = append(findings, checkCC008(pf, fn)...)
		}
	}

	return findings
}

// CC-001: Missing cur realm crossing guard or uncrossed external realm call.
func checkCC001(pc *pkgContext, pf *parsedFile, fn *ast.FuncDecl) []Finding {
	var out []Finding
	hasRealmFirstParam := firstParamIsRealm(fn)

	if pc.isRealm && fn.Recv == nil && ast.IsExported(fn.Name.Name) && fn.Name.Name != "Render" {
		mutates, reason := funcMutatesRealmState(pc, fn.Body)
		if mutates && !hasRealmFirstParam {
			pos := pf.fset.Position(fn.Pos())
			out = append(out, Finding{
				RuleID:      "CC-001",
				RuleName:    ruleName("CC-001"),
				Severity:    SeverityCritical,
				File:        pf.relPath,
				Line:        pos.Line,
				Column:      pos.Column,
				Function:    fn.Name.Name,
				Message:     fmt.Sprintf("Exported mutating realm function `%s` is missing `cur realm` as its first parameter (%s).", fn.Name.Name, reason),
				Remediation: fmt.Sprintf("Change signature to `func %s(cur realm, ...)` and authenticate callers via `cur.Previous().Address()`.", fn.Name.Name),
			})
		}
	}

	// Check external gno.land/r/... realm calls missing cross(...).
	if len(pc.extRealmImports) > 0 {
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkgIdent, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			impPath, isExtRealm := pc.extRealmImports[pkgIdent.Name]
			if !isExtRealm {
				return true
			}
			fnName := sel.Sel.Name
			if isLikelyReadOnlyMethod(fnName) {
				return true
			}
			if !callHasCrossArg(call) {
				pos := pf.fset.Position(call.Pos())
				out = append(out, Finding{
					RuleID:      "CC-001",
					RuleName:    ruleName("CC-001"),
					Severity:    SeverityCritical,
					File:        pf.relPath,
					Line:        pos.Line,
					Column:      pos.Column,
					Function:    fn.Name.Name,
					Message:     fmt.Sprintf("Call to external realm `%s.%s` (%s) does not pass `cross(cur)`.", pkgIdent.Name, fnName, impPath),
					Remediation: fmt.Sprintf("Pass `cross(cur)` as the first argument when crossing into `%s.%s`.", pkgIdent.Name, fnName),
				})
			}
			return true
		})
	}

	return out
}

func firstParamIsRealm(fn *ast.FuncDecl) bool {
	if fn.Type.Params == nil || len(fn.Type.Params.List) == 0 {
		return false
	}
	return exprString(fn.Type.Params.List[0].Type) == "realm"
}

func funcMutatesRealmState(pc *pkgContext, body *ast.BlockStmt) (bool, string) {
	mutates := false
	reason := ""
	ast.Inspect(body, func(n ast.Node) bool {
		if mutates {
			return false
		}
		switch node := n.(type) {
		case *ast.AssignStmt:
			if node.Tok == token.DEFINE {
				return true
			}
			for _, lhs := range node.Lhs {
				if root := rootIdentName(lhs); root != "" {
					if _, isPkgVar := pc.pkgVars[root]; isPkgVar {
						mutates = true
						reason = "writes package state `" + root + "`"
						return false
					}
				}
			}
		case *ast.IncDecStmt:
			if root := rootIdentName(node.X); root != "" {
				if _, isPkgVar := pc.pkgVars[root]; isPkgVar {
					mutates = true
					reason = "mutates package state `" + root + "`"
					return false
				}
			}
		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			method := sel.Sel.Name
			if root := rootIdentName(sel.X); root != "" {
				if _, isPkgVar := pc.pkgVars[root]; isPkgVar && isMutatingMethod(method) {
					mutates = true
					reason = fmt.Sprintf("calls mutating method `%s.%s`", root, method)
					return false
				}
				if _, isExtRealm := pc.extRealmImports[root]; isExtRealm && !isLikelyReadOnlyMethod(method) {
					mutates = true
					reason = fmt.Sprintf("calls external realm `%s.%s`", root, method)
					return false
				}
			}
			if method == "SendCoins" || method == "Emit" {
				mutates = true
				reason = "triggers chain side effect `" + method + "`"
				return false
			}
		}
		return true
	})
	return mutates, reason
}

// CC-002: Confused-deputy authorization via OriginCaller().
func checkCC002(pf *parsedFile, fn *ast.FuncDecl) []Finding {
	var out []Finding
	hasDirectCallGuard := funcHasDirectCallGuard(fn.Body)
	if hasDirectCallGuard {
		return nil
	}

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := callName(call)
		if name == "OriginCaller" || strings.HasSuffix(name, ".OriginCaller") {
			pos := pf.fset.Position(call.Pos())
			out = append(out, Finding{
				RuleID:      "CC-002",
				RuleName:    ruleName("CC-002"),
				Severity:    SeverityCritical,
				File:        pf.relPath,
				Line:        pos.Line,
				Column:      pos.Column,
				Function:    fn.Name.Name,
				Message:     fmt.Sprintf("`%s()` used without a direct-call guard; a malicious intermediary realm can exploit confused-deputy authorization.", name),
				Remediation: "Authenticate using `cur.Previous().Address()` (or guard with `if !cur.Previous().IsUserCall() { panic(...) }` when direct EOA calls are strictly required).",
			})
		}
		return true
	})
	return out
}

// CC-003: Unbounded avl.Tree iteration or package collection loop.
func checkCC003(pc *pkgContext, pf *parsedFile, fn *ast.FuncDecl) []Finding {
	var out []Finding

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			method := sel.Sel.Name
			if method != "Iterate" && method != "ReverseIterate" {
				return true
			}
			if len(node.Args) < 3 {
				return true
			}
			cb, ok := node.Args[len(node.Args)-1].(*ast.FuncLit)
			if !ok || cb.Body == nil {
				return true
			}
			if !callbackHasEarlyStop(cb.Body) {
				pos := pf.fset.Position(node.Pos())
				out = append(out, Finding{
					RuleID:      "CC-003",
					RuleName:    ruleName("CC-003"),
					Severity:    SeverityHigh,
					File:        pf.relPath,
					Line:        pos.Line,
					Column:      pos.Column,
					Function:    fn.Name.Name,
					Message:     fmt.Sprintf("Unbounded `%s` traversal never returns true to stop iteration; gas grows linearly with state size.", exprString(sel)),
					Remediation: "Track a row counter and return `count >= pageSize`, or switch to `IterateByOffset(offset, pageSize, ...)`.",
				})
			}
		case *ast.RangeStmt:
			if fn.Name.Name != "Render" && !strings.HasPrefix(fn.Name.Name, "render") && !ast.IsExported(fn.Name.Name) {
				return true
			}
			if id, ok := node.X.(*ast.Ident); ok && pc.pkgVarIsColl[id.Name] {
				if !loopHasBound(node.Body) {
					pos := pf.fset.Position(node.Pos())
					out = append(out, Finding{
						RuleID:      "CC-003",
						RuleName:    ruleName("CC-003"),
						Severity:    SeverityHigh,
						File:        pf.relPath,
						Line:        pos.Line,
						Column:      pos.Column,
						Function:    fn.Name.Name,
						Message:     fmt.Sprintf("Unbounded `range %s` over package-level collection in `%s` lacks pagination or early exit.", id.Name, fn.Name.Name),
						Remediation: "Slice a bounded window or break after `pageSize` entries to prevent gas exhaustion.",
					})
				}
			}
		}
		return true
	})

	return out
}

func callbackHasEarlyStop(body *ast.BlockStmt) bool {
	canStop := false
	ast.Inspect(body, func(n ast.Node) bool {
		if _, isNested := n.(*ast.FuncLit); isNested {
			return false
		}
		ret, ok := n.(*ast.ReturnStmt)
		if !ok || len(ret.Results) == 0 {
			return true
		}
		if id, ok := ret.Results[0].(*ast.Ident); ok && id.Name == "false" {
			return true
		}
		// Any non-false return expression (true, rows >= pageSize, n >= limit, etc.) bounds the loop.
		canStop = true
		return false
	})
	return canStop
}

func loopHasBound(body *ast.BlockStmt) bool {
	bounded := false
	ast.Inspect(body, func(n ast.Node) bool {
		if _, isNested := n.(*ast.FuncLit); isNested {
			return false
		}
		switch s := n.(type) {
		case *ast.BranchStmt:
			if s.Tok == token.BREAK {
				bounded = true
				return false
			}
		case *ast.ReturnStmt:
			bounded = true
			return false
		}
		return true
	})
	return bounded
}

// CC-004: Unchecked banker.SendCoins or coin-attachment assumptions.
func checkCC004(pc *pkgContext, pf *parsedFile, fn *ast.FuncDecl) []Finding {
	var out []Finding
	hasDirectGuard := funcHasDirectCallGuard(fn.Body)
	hasAmountGuard := funcHasPositiveAmountGuard(fn.Body)
	hasDenomCheck := funcHasDenomAndLenCheck(fn.Body)
	isNoCoinsGuard := isPureNoCoinsHelper(fn)

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := callName(call)
		switch {
		case name == "SendCoins" || strings.HasSuffix(name, ".SendCoins"):
			if !hasAmountGuard {
				pos := pf.fset.Position(call.Pos())
				out = append(out, Finding{
					RuleID:      "CC-004",
					RuleName:    ruleName("CC-004"),
					Severity:    SeverityHigh,
					File:        pf.relPath,
					Line:        pos.Line,
					Column:      pos.Column,
					Function:    fn.Name.Name,
					Message:     fmt.Sprintf("`%s` transfers coins without validating a positive amount or balance invariant in `%s`.", name, fn.Name.Name),
					Remediation: "Guard with `if amount <= 0 { panic(\"invalid amount\") }` and verify solvency before calling `SendCoins`.",
				})
			}
		case name == "OriginSend" || strings.HasSuffix(name, ".OriginSend"):
			if isNoCoinsGuard {
				return true
			}
			if !hasDirectGuard || !hasDenomCheck {
				missing := []string{}
				if !hasDirectGuard {
					missing = append(missing, "direct-call guard (`cur.Previous().IsUserCall()`)")
				}
				if !hasDenomCheck {
					missing = append(missing, "exact denom/length check (`len(sent) == 1 && sent.AmountOf(\"ugnot\") == expected`)")
				}
				pos := pf.fset.Position(call.Pos())
				out = append(out, Finding{
					RuleID:      "CC-004",
					RuleName:    ruleName("CC-004"),
					Severity:    SeverityHigh,
					File:        pf.relPath,
					Line:        pos.Line,
					Column:      pos.Column,
					Function:    fn.Name.Name,
					Message:     fmt.Sprintf("`%s()` in `%s` is missing %s.", name, fn.Name.Name, strings.Join(missing, " and ")),
					Remediation: "Verify `cur.Previous().IsUserCall()` and enforce `len(sent) == 1 && sent.AmountOf(\"ugnot\") == expected` before crediting funds.",
				})
			}
		}
		return true
	})

	// Check payable-named exported realm functions that mutate state without reading OriginSend.
	if pc.isRealm && fn.Recv == nil && ast.IsExported(fn.Name.Name) && isPayableFuncName(fn.Name.Name) {
		mutates, _ := funcMutatesRealmState(pc, fn.Body)
		if mutates && !funcCallsOriginSend(fn.Body) && !funcCallsAny(fn.Body, pc.helperChecksOS) {
			pos := pf.fset.Position(fn.Pos())
			out = append(out, Finding{
				RuleID:      "CC-004",
				RuleName:    ruleName("CC-004"),
				Severity:    SeverityHigh,
				File:        pf.relPath,
				Line:        pos.Line,
				Column:      pos.Column,
				Function:    fn.Name.Name,
				Message:     fmt.Sprintf("Payable entrypoint `%s` mutates realm state without inspecting attached coins via `OriginSend()`.", fn.Name.Name),
				Remediation: "Inspect `unsafe.OriginSend()` with `cur.Previous().IsUserCall()` and verify exact `ugnot` amount before updating balances.",
			})
		}
	}

	return out
}

func isPureNoCoinsHelper(fn *ast.FuncDecl) bool {
	if fn.Name.Name == "noCoins" || strings.Contains(strings.ToLower(fn.Name.Name), "nocoins") {
		return true
	}
	// Pattern: if ... && len(OriginSend()) > 0 { panic(...) }
	hasLenCheck := false
	hasPanic := false
	hasOtherWrite := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			name := callName(node)
			if name == "len" {
				hasLenCheck = true
			}
			if name == "panic" {
				hasPanic = true
			}
		case *ast.AssignStmt:
			hasOtherWrite = true
		}
		return true
	})
	return hasLenCheck && hasPanic && !hasOtherWrite
}

func isPayableFuncName(name string) bool {
	lower := strings.ToLower(name)
	for _, neg := range []string{"refund", "unfund", "unstake", "withdraw", "cancel", "clawback", "revoke"} {
		if strings.Contains(lower, neg) {
			return false
		}
	}
	for _, kw := range []string{"deposit", "mint", "stake", "buy", "fund", "escrow", "lockfunds"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// CC-005: Unsafe init() side effects or non-deterministic assumptions.
func checkCC005(pc *pkgContext, pf *parsedFile, fn *ast.FuncDecl) []Finding {
	if fn.Recv != nil || fn.Name.Name != "init" {
		return nil
	}
	var out []Finding
	var ifDepth int

	var walk func(ast.Node)
	walk = func(n ast.Node) {
		if n == nil {
			return
		}
		if _, isIf := n.(*ast.IfStmt); isIf {
			ifDepth++
			defer func() { ifDepth-- }()
		}
		if call, ok := n.(*ast.CallExpr); ok {
			name := callName(call)
			switch {
			case name == "time.Now" || strings.HasSuffix(name, ".ChainHeight") || strings.HasSuffix(name, ".GetHeight"):
				pos := pf.fset.Position(call.Pos())
				out = append(out, Finding{
					RuleID:      "CC-005",
					RuleName:    ruleName("CC-005"),
					Severity:    SeverityHigh,
					File:        pf.relPath,
					Line:        pos.Line,
					Column:      pos.Column,
					Function:    "init",
					Message:     fmt.Sprintf("`init()` reads chain time/height via `%s()`, creating non-deterministic deploy assumptions.", name),
					Remediation: "Remove time/height reads from `init()` and capture timestamps inside an explicit crossing transaction.",
				})
			case strings.Contains(name, "banker.") || strings.HasSuffix(name, ".SendCoins") ||
				strings.HasSuffix(name, ".OriginSend") || strings.HasSuffix(name, ".OriginCaller") ||
				strings.HasSuffix(name, ".PreviousRealm") || strings.HasSuffix(name, ".Emit"):
				pos := pf.fset.Position(call.Pos())
				out = append(out, Finding{
					RuleID:      "CC-005",
					RuleName:    ruleName("CC-005"),
					Severity:    SeverityHigh,
					File:        pf.relPath,
					Line:        pos.Line,
					Column:      pos.Column,
					Function:    "init",
					Message:     fmt.Sprintf("`init()` invokes runtime/banker side effect `%s()` during package load.", name),
					Remediation: "Move runtime-dependent initialization out of `init()` into a one-time guarded crossing entrypoint.",
				})
			default:
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
					root := rootIdentName(sel.X)
					if pc.pkgVarIsTree[root] && (sel.Sel.Name == "Set" || sel.Sel.Name == "Remove") && ifDepth == 0 {
						pos := pf.fset.Position(call.Pos())
						out = append(out, Finding{
							RuleID:      "CC-005",
							RuleName:    ruleName("CC-005"),
							Severity:    SeverityHigh,
							File:        pf.relPath,
							Line:        pos.Line,
							Column:      pos.Column,
							Function:    "init",
							Message:     fmt.Sprintf("`init()` mutates persistent tree `%s.%s` without an idempotency guard.", root, sel.Sel.Name),
							Remediation: "Guard persistent tree seeding in `init()` or move it to an explicit `Bootstrap(cur realm, ...)` call.",
						})
					}
				}
			}
		}
		ast.Inspect(n, func(child ast.Node) bool {
			if child == n || child == nil {
				return true
			}
			walk(child)
			return false
		})
	}
	walk(fn.Body)
	return out
}

// CC-006: Unbounded user strings/slices stored into persistent realm storage.
func checkCC006(pc *pkgContext, pf *parsedFile, fn *ast.FuncDecl) []Finding {
	if !pc.isRealm || fn.Recv != nil || !ast.IsExported(fn.Name.Name) || fn.Name.Name == "Render" {
		return nil
	}
	// Collect string and slice parameters.
	var dynamicParams []string
	if fn.Type.Params != nil {
		for _, field := range fn.Type.Params.List {
			ts := exprString(field.Type)
			if ts == "string" || strings.HasPrefix(ts, "[]") {
				for _, name := range field.Names {
					if name.Name != "_" {
						dynamicParams = append(dynamicParams, name.Name)
					}
				}
			}
		}
	}
	if len(dynamicParams) == 0 {
		return nil
	}

	// Check if this function persists to a package-level tree/map/slice.
	persists := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if persists {
			return false
		}
		switch node := n.(type) {
		case *ast.CallExpr:
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
				root := rootIdentName(sel.X)
				if pc.pkgVarIsTree[root] && sel.Sel.Name == "Set" {
					persists = true
				}
			}
			if id, ok := node.Fun.(*ast.Ident); ok && id.Name == "append" && len(node.Args) > 0 {
				if root := rootIdentName(node.Args[0]); pc.pkgVarIsColl[root] {
					persists = true
				}
			}
		case *ast.AssignStmt:
			for _, lhs := range node.Lhs {
				if idx, ok := lhs.(*ast.IndexExpr); ok {
					if root := rootIdentName(idx.X); pc.pkgVarIsColl[root] {
						persists = true
					}
				}
			}
		}
		return !persists
	})
	if !persists {
		return nil
	}

	// If the function calls a domain validator / constructor (e.g. auditcheck.Validate, escrow.NewVault, Parse*),
	// trust that domain validation bounds those fields unless there are zero validation calls at all.
	checkedLen := collectLenCheckedIdents(fn.Body)
	validatedByHelper := collectValidatedIdents(fn.Body)

	var unguarded []string
	for _, p := range dynamicParams {
		if checkedLen[p] || validatedByHelper[p] {
			continue
		}
		// Short fixed-format keys like address/id/pkgPath passed to address() or lookup-only keys skip if never stored.
		if !paramUsedInWriteOrStruct(fn.Body, p) {
			continue
		}
		unguarded = append(unguarded, p)
	}

	if len(unguarded) == 0 {
		return nil
	}

	pos := pf.fset.Position(fn.Pos())
	return []Finding{{
		RuleID:      "CC-006",
		RuleName:    ruleName("CC-006"),
		Severity:    SeverityMedium,
		File:        pf.relPath,
		Line:        pos.Line,
		Column:      pos.Column,
		Function:    fn.Name.Name,
		Message:     fmt.Sprintf("Unbounded user input (%s) stored on-chain in `%s` without a byte-length cap (Onyx charges 100 ugnot/byte).", strings.Join(unguarded, ", "), fn.Name.Name),
		Remediation: fmt.Sprintf("Add explicit length bounds (e.g. `if len(%s) > maxLen { panic(\"input too long\") }`) before persisting.", unguarded[0]),
	}}
}

func collectLenCheckedIdents(body *ast.BlockStmt) map[string]bool {
	res := make(map[string]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		bin, ok := n.(*ast.BinaryExpr)
		if !ok {
			return true
		}
		switch bin.Op {
		case token.GTR, token.GEQ, token.LSS, token.LEQ, token.EQL, token.NEQ:
			for _, side := range []ast.Expr{bin.X, bin.Y} {
				if call, ok := side.(*ast.CallExpr); ok && callName(call) == "len" && len(call.Args) == 1 {
					if id := rootIdentName(call.Args[0]); id != "" {
						res[id] = true
					}
				}
			}
		}
		return true
	})
	return res
}

func collectValidatedIdents(body *ast.BlockStmt) map[string]bool {
	res := make(map[string]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := callName(call)
		lower := strings.ToLower(name)
		isValidator := strings.Contains(lower, "validate") ||
			strings.Contains(lower, "parse") ||
			strings.Contains(lower, "check") ||
			strings.Contains(lower, "sanitize") ||
			strings.Contains(lower, "newvault") ||
			strings.Contains(lower, "newreport") ||
			strings.Contains(lower, "submit") ||
			strings.Contains(lower, "requestrevision") ||
			strings.Contains(lower, "address")
		if !isValidator {
			return true
		}
		for _, arg := range call.Args {
			ast.Inspect(arg, func(an ast.Node) bool {
				if id, ok := an.(*ast.Ident); ok {
					res[id.Name] = true
				}
				return true
			})
		}
		return true
	})
	return res
}

func paramUsedInWriteOrStruct(body *ast.BlockStmt, param string) bool {
	used := false
	ast.Inspect(body, func(n ast.Node) bool {
		if used {
			return false
		}
		switch node := n.(type) {
		case *ast.KeyValueExpr:
			if identInExpr(node.Value, param) {
				used = true
			}
		case *ast.CallExpr:
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Set" {
				for _, arg := range node.Args {
					if identInExpr(arg, param) {
						used = true
					}
				}
			}
			if id, ok := node.Fun.(*ast.Ident); ok && id.Name == "append" {
				for _, arg := range node.Args[1:] {
					if identInExpr(arg, param) {
						used = true
					}
				}
			}
		case *ast.AssignStmt:
			for _, rhs := range node.Rhs {
				if identInExpr(rhs, param) {
					used = true
				}
			}
		}
		return !used
	})
	return used
}

// CC-007: Unhandled panic / integer overflow in coin arithmetic.
func checkCC007(pc *pkgContext, pf *parsedFile, fn *ast.FuncDecl) []Finding {
	var out []Finding
	hasOverflowGuard := funcHasOverflowGuard(fn.Body)
	checkedDivisors := collectZeroGuardedIdents(fn.Body)
	reportedLines := make(map[int]bool)

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.BinaryExpr:
			if node.Op == token.QUO || node.Op == token.REM {
				if id, ok := node.Y.(*ast.Ident); ok && !checkedDivisors[id.Name] && !pc.pkgNonZeroConsts[id.Name] && !isConstantLike(id.Name) {
					pos := pf.fset.Position(node.Pos())
					if !reportedLines[pos.Line] {
						reportedLines[pos.Line] = true
						out = append(out, Finding{
							RuleID:      "CC-007",
							RuleName:    ruleName("CC-007"),
							Severity:    SeverityMedium,
							File:        pf.relPath,
							Line:        pos.Line,
							Column:      pos.Column,
							Function:    fn.Name.Name,
							Message:     fmt.Sprintf("Division by `%s` without a zero-divisor guard can panic and halt execution.", id.Name),
							Remediation: fmt.Sprintf("Check `if %s <= 0 { panic(\"division by zero\") }` before dividing.", id.Name),
						})
					}
				}
				return true
			}
			if node.Op == token.MUL || node.Op == token.ADD {
				if isStringConcat(node) {
					return true
				}
				if (exprMentionsCoinVar(node.X) || exprMentionsCoinVar(node.Y)) && !hasOverflowGuard {
					// Skip trivial constant +1/-1 counters.
					if node.Op == token.ADD && (isSmallIntLit(node.X) || isSmallIntLit(node.Y)) {
						return true
					}
					pos := pf.fset.Position(node.Pos())
					if !reportedLines[pos.Line] {
						reportedLines[pos.Line] = true
						out = append(out, Finding{
							RuleID:      "CC-007",
							RuleName:    ruleName("CC-007"),
							Severity:    SeverityMedium,
							File:        pf.relPath,
							Line:        pos.Line,
							Column:      pos.Column,
							Function:    fn.Name.Name,
							Message:     fmt.Sprintf("Unchecked coin arithmetic (`%s`) lacks overflow or negative-value bounds.", exprString(node)),
							Remediation: "Guard against negative values and `math.MaxInt64` overflow before adding or multiplying ugnot amounts.",
						})
					}
				}
			}
		case *ast.AssignStmt:
			if node.Tok == token.ADD_ASSIGN || node.Tok == token.MUL_ASSIGN {
				if len(node.Lhs) == 1 && len(node.Rhs) == 1 && !isStringExpr(node.Rhs[0]) {
					if (exprMentionsCoinVar(node.Lhs[0]) || exprMentionsCoinVar(node.Rhs[0])) && !hasOverflowGuard {
						if node.Tok == token.ADD_ASSIGN && isSmallIntLit(node.Rhs[0]) {
							return true
						}
						pos := pf.fset.Position(node.Pos())
						if !reportedLines[pos.Line] {
							reportedLines[pos.Line] = true
							out = append(out, Finding{
								RuleID:      "CC-007",
								RuleName:    ruleName("CC-007"),
								Severity:    SeverityMedium,
								File:        pf.relPath,
								Line:        pos.Line,
								Column:      pos.Column,
								Function:    fn.Name.Name,
								Message:     fmt.Sprintf("Unchecked coin accumulation (`%s %s %s`) lacks overflow or negative-value bounds.", exprString(node.Lhs[0]), node.Tok.String(), exprString(node.Rhs[0])),
								Remediation: "Verify `amount > 0` and `balance <= maxInt64 - amount` (or run an accounting invariant check) on coin arithmetic.",
							})
						}
					}
				}
			}
		}
		return true
	})

	return out
}

// CC-008: Unescaped Markdown interpolation in Render functions.
func checkCC008(pf *parsedFile, fn *ast.FuncDecl) []Finding {
	lowerName := strings.ToLower(fn.Name.Name)
	if fn.Name.Name != "Render" && !strings.HasPrefix(lowerName, "render") && !strings.Contains(lowerName, "row") && !strings.Contains(lowerName, "markdown") {
		return nil
	}

	var out []Finding
	reportedLines := make(map[int]bool)

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := callName(call)
		isMarkdownSink := strings.HasSuffix(name, ".WriteString") || strings.HasSuffix(name, ".Sprintf")
		if !isMarkdownSink || len(call.Args) == 0 {
			return true
		}

		// Inspect arguments for Markdown templates combined with raw user-text fields.
		hasMarkdownLit := false
		var rawFields []string
		for _, arg := range call.Args {
			if exprHasMarkdownLiteral(arg) {
				hasMarkdownLit = true
			}
			rawFields = append(rawFields, findUnsanitizedUserFields(arg)...)
		}

		if hasMarkdownLit && len(rawFields) > 0 {
			pos := pf.fset.Position(call.Pos())
			if !reportedLines[pos.Line] {
				reportedLines[pos.Line] = true
				out = append(out, Finding{
					RuleID:      "CC-008",
					RuleName:    ruleName("CC-008"),
					Severity:    SeverityLow,
					File:        pf.relPath,
					Line:        pos.Line,
					Column:      pos.Column,
					Function:    fn.Name.Name,
					Message:     fmt.Sprintf("User-controlled field (%s) interpolated into Markdown output without escaping.", strings.Join(dedupe(rawFields), ", ")),
					Remediation: "Wrap user-supplied strings with `sanitize.TableCell(...)`, `sanitize.InlineText(...)`, or `sanitize.URL(...)` before rendering.",
				})
			}
		}
		return true
	})

	return out
}

func exprHasMarkdownLiteral(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if found {
			return false
		}
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		s := lit.Value
		if strings.Contains(s, "|") || strings.Contains(s, "](") || strings.Contains(s, "# ") || strings.Contains(s, "> ") || strings.Contains(s, "<gno-") {
			found = true
		}
		return !found
	})
	return found
}

func findUnsanitizedUserFields(e ast.Expr) []string {
	var fields []string
	var walk func(ast.Expr)
	walk = func(node ast.Expr) {
		if node == nil {
			return
		}
		switch x := node.(type) {
		case *ast.CallExpr:
			cname := callName(x)
			if isSanitizerCall(cname) {
				return // subtree is sanitized
			}
			for _, arg := range x.Args {
				walk(arg)
			}
		case *ast.BinaryExpr:
			walk(x.X)
			walk(x.Y)
		case *ast.ParenExpr:
			walk(x.X)
		case *ast.SelectorExpr:
			if ast.IsExported(x.Sel.Name) && isUserTextField(x.Sel.Name) {
				fields = append(fields, exprString(x))
			}
		case *ast.Ident:
			if isUserTextField(x.Name) {
				fields = append(fields, x.Name)
			}
		}
	}
	walk(e)
	return fields
}

func isSanitizerCall(name string) bool {
	lower := strings.ToLower(name)
	for _, safe := range []string{
		"sanitize.", "safetext", "safecell", "escape", "clean", "prooflink",
		"jstr", "shortaddr", "format", "strconv.", "replace", "url.", "grade",
	} {
		if strings.Contains(lower, safe) {
			return true
		}
	}
	return false
}

func isUserTextField(name string) bool {
	lower := strings.ToLower(name)
	switch lower {
	case "title", "summary", "note", "proof", "description", "comment", "bio", "body", "reason", "message", "userurl", "website", "name", "label":
		return true
	}
	return false
}

// --- AST helper functions ---

func ruleName(id string) string {
	if r, ok := FindRule(id); ok {
		return r.Name
	}
	return id
}

func callName(call *ast.CallExpr) string {
	return exprString(call.Fun)
}

func exprString(e ast.Expr) string {
	if e == nil {
		return ""
	}
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return exprString(x.X) + "." + x.Sel.Name
	case *ast.StarExpr:
		return "*" + exprString(x.X)
	case *ast.ArrayType:
		return "[]" + exprString(x.Elt)
	case *ast.MapType:
		return "map[" + exprString(x.Key) + "]" + exprString(x.Value)
	case *ast.CallExpr:
		return exprString(x.Fun) + "(...)"
	case *ast.BinaryExpr:
		return exprString(x.X) + " " + x.Op.String() + " " + exprString(x.Y)
	case *ast.BasicLit:
		return x.Value
	case *ast.IndexExpr:
		return exprString(x.X) + "[" + exprString(x.Index) + "]"
	case *ast.ParenExpr:
		return "(" + exprString(x.X) + ")"
	default:
		return ""
	}
}

func rootIdentName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return rootIdentName(x.X)
	case *ast.IndexExpr:
		return rootIdentName(x.X)
	case *ast.StarExpr:
		return rootIdentName(x.X)
	default:
		return ""
	}
}

func isMutatingMethod(name string) bool {
	switch name {
	case "Set", "Remove", "Delete", "Append", "Push", "Pop", "Transfer", "Mint", "Burn", "SendCoins", "Emit", "Clear", "Insert":
		return true
	}
	return false
}

func isLikelyReadOnlyMethod(name string) bool {
	if name == "Render" || name == "Stats" || name == "BalanceOf" || name == "TotalSupply" || name == "VaultCount" || name == "Count" {
		return true
	}
	for _, pfx := range []string{"Get", "Resolve", "List", "Has", "Is", "Query", "Read", "Lookup", "Find"} {
		if strings.HasPrefix(name, pfx) {
			return true
		}
	}
	return false
}

func callHasCrossArg(call *ast.CallExpr) bool {
	for _, arg := range call.Args {
		if c, ok := arg.(*ast.CallExpr); ok {
			if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "cross" {
				return true
			}
		}
		if id, ok := arg.(*ast.Ident); ok && id.Name == "cross" {
			return true
		}
	}
	return false
}

func funcHasDirectCallGuard(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			name := callName(call)
			if strings.HasSuffix(name, "IsUserCall") || strings.HasSuffix(name, "AssertOriginCall") {
				found = true
			}
		}
		return !found
	})
	return found
}

func funcHasPositiveAmountGuard(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		switch node := n.(type) {
		case *ast.BinaryExpr:
			if node.Op == token.LEQ || node.Op == token.LSS || node.Op == token.GTR || node.Op == token.GEQ {
				if isZeroLit(node.X) || isZeroLit(node.Y) {
					found = true
				}
			}
		case *ast.CallExpr:
			name := callName(node)
			if strings.Contains(name, "IsPositive") || strings.Contains(name, "CheckInvariants") || strings.Contains(name, "settle") {
				found = true
			}
		}
		return !found
	})
	return found
}

func funcHasDenomAndLenCheck(body *ast.BlockStmt) bool {
	hasAmountOf := false
	hasLenOrExact := false
	ast.Inspect(body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			name := callName(call)
			if strings.HasSuffix(name, ".AmountOf") || strings.HasSuffix(name, ".AmountOfDenom") {
				hasAmountOf = true
			}
			if name == "len" {
				hasLenOrExact = true
			}
		}
		return true
	})
	return hasAmountOf && hasLenOrExact
}

func funcCallsOriginSend(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			name := callName(call)
			if name == "OriginSend" || strings.HasSuffix(name, ".OriginSend") {
				found = true
			}
		}
		return !found
	})
	return found
}

func funcCallsAny(body *ast.BlockStmt, names map[string]bool) bool {
	if len(names) == 0 {
		return false
	}
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			if names[callName(call)] {
				found = true
			}
		}
		return !found
	})
	return found
}

func funcHasOverflowGuard(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		switch node := n.(type) {
		case *ast.Ident:
			lower := strings.ToLower(node.Name)
			if strings.Contains(lower, "maxint") || strings.Contains(lower, "overflow") || strings.Contains(lower, "safeadd") || strings.Contains(lower, "safemul") || lower == "settle" || lower == "sumspecs" {
				found = true
			}
		case *ast.SelectorExpr:
			lower := strings.ToLower(node.Sel.Name)
			if strings.Contains(lower, "maxint") || strings.Contains(lower, "overflow") || strings.Contains(lower, "safeadd") || strings.Contains(lower, "safemul") || strings.Contains(lower, "checkinvariants") || lower == "sumspecs" {
				found = true
			}
		}
		return !found
	})
	return found
}

func collectZeroGuardedIdents(body *ast.BlockStmt) map[string]bool {
	res := make(map[string]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		bin, ok := n.(*ast.BinaryExpr)
		if !ok {
			return true
		}
		switch bin.Op {
		case token.EQL, token.NEQ, token.LEQ, token.LSS, token.GTR, token.GEQ:
			if isZeroLit(bin.Y) {
				if id, ok := bin.X.(*ast.Ident); ok {
					res[id.Name] = true
				}
			} else if isZeroLit(bin.X) {
				if id, ok := bin.Y.(*ast.Ident); ok {
					res[id.Name] = true
				}
			}
		}
		return true
	})
	return res
}

func isZeroLit(e ast.Expr) bool {
	lit, ok := e.(*ast.BasicLit)
	return ok && lit.Kind == token.INT && lit.Value == "0"
}

func exprIsNonZeroIntConst(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return x.Kind == token.INT && x.Value != "0"
	case *ast.CallExpr:
		if len(x.Args) == 1 {
			return exprIsNonZeroIntConst(x.Args[0])
		}
	case *ast.ParenExpr:
		return exprIsNonZeroIntConst(x.X)
	}
	return false
}

func isSmallIntLit(e ast.Expr) bool {
	lit, ok := e.(*ast.BasicLit)
	return ok && lit.Kind == token.INT && (lit.Value == "0" || lit.Value == "1")
}

func isConstantLike(name string) bool {
	if len(name) == 0 {
		return false
	}
	lower := strings.ToLower(name)
	for _, c := range []string{"page", "size", "width", "scale", "base", "denom", "unit", "hour", "day", "sec", "min", "max", "bps", "precision"} {
		if strings.Contains(lower, c) {
			return true
		}
	}
	return false
}

func isStringExpr(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if found {
			return false
		}
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			found = true
		}
		if call, ok := n.(*ast.CallExpr); ok {
			cname := callName(call)
			if strings.HasPrefix(cname, "strconv.") || strings.HasPrefix(cname, "strings.") || strings.Contains(cname, "Format") || strings.Contains(cname, "String") {
				found = true
			}
		}
		return !found
	})
	return found
}

func isStringConcat(bin *ast.BinaryExpr) bool {
	if bin.Op != token.ADD {
		return false
	}
	return isStringExpr(bin.X) || isStringExpr(bin.Y)
}

func exprMentionsCoinVar(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if found {
			return false
		}
		id, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		lower := strings.ToLower(id.Name)
		for _, kw := range []string{"amount", "ugnot", "coin", "price", "fee", "payout", "total", "balance", "reward", "deposit", "supply", "shares", "rate", "stake", "mint", "refund", "budget", "cost", "released", "deposited"} {
			if strings.Contains(lower, kw) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func identInExpr(e ast.Expr, name string) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if found {
			return false
		}
		if id, ok := n.(*ast.Ident); ok && id.Name == name {
			found = true
		}
		return !found
	})
	return found
}

func dedupe(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func sortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if SeverityRank(findings[i].Severity) != SeverityRank(findings[j].Severity) {
			return SeverityRank(findings[i].Severity) > SeverityRank(findings[j].Severity)
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		return findings[i].Message < findings[j].Message
	})
}
