package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/khanglvm/crosscheck/cli/analyzer"
	"github.com/khanglvm/crosscheck/cli/mcp"
)

const defaultRegistryRealm = "gno.land/r/nym-khanglvm001/crosscheck"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "mcp":
		return runMCP(stdin, stdout, stderr)
	case "attest-cmd":
		return runAttestCmd(args[1:], stdout, stderr)
	case "rules":
		return runRules(stdout)
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "crosscheck %s\n", analyzer.ToolVersion)
		return 0
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "crosscheck: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "CrossCheck: Gno.land v1.8.1-rc.1 AST static security analyzer, MCP server, and attestation CLI")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  crosscheck scan <dir|file> [--format text|json|sarif] [--fail-on critical|high|medium|low]")
	fmt.Fprintln(w, "  crosscheck mcp")
	fmt.Fprintln(w, "  crosscheck attest-cmd <dir|file> --pkg-path <gno.land/r/...> [--realm <registry>] [--chainid onyx-1] [--remote <rpc>] [--key <key>] [--summary <text>]")
	fmt.Fprintln(w, "  crosscheck rules")
	fmt.Fprintln(w, "  crosscheck version")
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "Output format: text, json, or sarif")
	failOn := fs.String("fail-on", "", "Exit with code 1 if any finding meets or exceeds severity: critical, high, medium, low")

	// Allow flags either before or after positional target path.
	target, flagArgs := splitPositionalAndFlags(args, map[string]bool{"--format": true, "-format": true, "--fail-on": true, "-fail-on": true})
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if target == "" && fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	if target == "" {
		fmt.Fprintln(stderr, "crosscheck scan: missing target file or directory")
		return 2
	}

	report, err := analyzer.ScanPath(target)
	if err != nil {
		fmt.Fprintf(stderr, "crosscheck scan: %v\n", err)
		return 2
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "text":
		writeTextReport(stdout, report)
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(stderr, "crosscheck scan: encode json: %v\n", err)
			return 2
		}
	case "sarif":
		data, err := analyzer.ToSARIF(report)
		if err != nil {
			fmt.Fprintf(stderr, "crosscheck scan: encode sarif: %v\n", err)
			return 2
		}
		fmt.Fprintln(stdout, string(data))
	default:
		fmt.Fprintf(stderr, "crosscheck scan: unsupported format %q (expected text, json, or sarif)\n", *format)
		return 2
	}

	if *failOn != "" {
		threshold, ok := parseSeverity(*failOn)
		if !ok {
			fmt.Fprintf(stderr, "crosscheck scan: invalid --fail-on severity %q\n", *failOn)
			return 2
		}
		for _, f := range report.Findings {
			if analyzer.SeverityRank(f.Severity) >= analyzer.SeverityRank(threshold) {
				return 1
			}
		}
	}
	return 0
}

func runMCP(stdin io.Reader, stdout, stderr io.Writer) int {
	srv := mcp.NewServer(stdin, stdout)
	if err := srv.Serve(); err != nil {
		fmt.Fprintf(stderr, "crosscheck mcp: %v\n", err)
		return 1
	}
	return 0
}

func runAttestCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("attest-cmd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pkgPath := fs.String("pkg-path", "", "On-chain Gno package or realm path being attested (e.g. gno.land/r/nym-khanglvm001/crosscheck)")
	realm := fs.String("realm", defaultRegistryRealm, "CrossCheck attestation registry realm path")
	chainID := fs.String("chainid", "onyx-1", "Target Gno chain ID")
	remote := fs.String("remote", "https://rpc.onyx.testnets.gno.land:443", "Target Gno RPC endpoint")
	keyName := fs.String("key", "crosscheck-auditor", "gnokey local key name")
	summary := fs.String("summary", "", "Optional attestation summary note (<= 240 chars)")

	flagsWithVal := map[string]bool{
		"--pkg-path": true, "-pkg-path": true,
		"--realm": true, "-realm": true,
		"--chainid": true, "-chainid": true,
		"--remote": true, "-remote": true,
		"--key": true, "-key": true,
		"--summary": true, "-summary": true,
	}
	target, flagArgs := splitPositionalAndFlags(args, flagsWithVal)
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if target == "" && fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	if target == "" {
		fmt.Fprintln(stderr, "crosscheck attest-cmd: missing target directory or file")
		return 2
	}

	report, err := analyzer.ScanPath(target)
	if err != nil {
		fmt.Fprintf(stderr, "crosscheck attest-cmd: %v\n", err)
		return 2
	}

	pkg := strings.TrimSpace(*pkgPath)
	if pkg == "" {
		pkg = report.ModulePath
	}
	if pkg == "" {
		fmt.Fprintln(stderr, "crosscheck attest-cmd: --pkg-path is required when gnomod.toml is absent")
		return 2
	}

	note := strings.TrimSpace(*summary)
	if note == "" {
		note = fmt.Sprintf("CrossCheck v%s AST scan: grade %s (%dC/%dH/%dM/%dL), report %s",
			report.ToolVersion, report.Grade,
			report.Counts.Critical, report.Counts.High, report.Counts.Medium, report.Counts.Low+report.Counts.Info,
			report.ReportHash[:12])
	}
	if len(note) > 240 {
		note = note[:240]
	}

	lowCount := report.Counts.Low + report.Counts.Info
	fmt.Fprintf(stdout, "# CrossCheck v%s attestation for %s\n", report.ToolVersion, pkg)
	fmt.Fprintf(stdout, "# Grade: %s | Critical: %d | High: %d | Medium: %d | Low/Info: %d\n",
		report.Grade, report.Counts.Critical, report.Counts.High, report.Counts.Medium, lowCount)
	fmt.Fprintf(stdout, "# Source SHA-256: %s\n", report.SourceHash)
	fmt.Fprintf(stdout, "# Report SHA-256: %s\n", report.ReportHash)
	fmt.Fprintf(stdout, "# Storage bytes:  %d (~%s Onyx deploy deposit)\n\n", report.Storage.SourceBytes, report.Storage.DeployDepositGNOT)

	fmt.Fprintf(stdout, "gnokey maketx call -pkgpath %s -func SubmitAttestation \\\n", shellQuote(*realm))
	fmt.Fprintf(stdout, "  -args %s \\\n", shellQuote(pkg))
	fmt.Fprintf(stdout, "  -args %s \\\n", shellQuote(report.SourceHash))
	fmt.Fprintf(stdout, "  -args %s \\\n", shellQuote(report.ReportHash))
	fmt.Fprintf(stdout, "  -args %s \\\n", shellQuote(report.ToolVersion))
	fmt.Fprintf(stdout, "  -args %d -args %d -args %d -args %d \\\n",
		report.Counts.Critical, report.Counts.High, report.Counts.Medium, lowCount)
	fmt.Fprintf(stdout, "  -args %d \\\n", report.Storage.SourceBytes)
	fmt.Fprintf(stdout, "  -args %s \\\n", shellQuote(note))
	fmt.Fprintf(stdout, "  -gas-fee 60000ugnot -gas-wanted 60000000 -broadcast \\\n")
	fmt.Fprintf(stdout, "  -chainid %s -remote %s %s\n", shellQuote(*chainID), shellQuote(*remote), shellQuote(*keyName))
	return 0
}

func runRules(stdout io.Writer) int {
	for _, r := range analyzer.AllRules() {
		fmt.Fprintf(stdout, "%s [%s] %s\n  %s\n", r.ID, r.Severity, r.Name, r.Summary)
	}
	return 0
}

func writeTextReport(w io.Writer, r *analyzer.Report) {
	fmt.Fprintf(w, "CrossCheck v%s | Grade: %s\n", r.ToolVersion, r.Grade)
	fmt.Fprintf(w, "Target:       %s (%d files)\n", r.Target, r.FilesScanned)
	if r.ModulePath != "" {
		fmt.Fprintf(w, "Module:       %s\n", r.ModulePath)
	}
	fmt.Fprintf(w, "Source Hash:  %s\n", r.SourceHash)
	fmt.Fprintf(w, "Report Hash:  %s\n", r.ReportHash)
	fmt.Fprintf(w, "Findings:     %d Critical | %d High | %d Medium | %d Low | %d Info\n",
		r.Counts.Critical, r.Counts.High, r.Counts.Medium, r.Counts.Low, r.Counts.Info)
	fmt.Fprintf(w, "Onyx Storage: %d bytes -> %d ugnot (%s) deploy deposit",
		r.Storage.SourceBytes, r.Storage.DeployDepositUgnot, r.Storage.DeployDepositGNOT)
	if r.Storage.EstBytesPerEntry > 0 {
		fmt.Fprintf(w, " | ~%d B/entry (%d ugnot/entry)", r.Storage.EstBytesPerEntry, r.Storage.EstUgnotPerEntry)
	}
	fmt.Fprintln(w)

	if len(r.ParseErrors) > 0 {
		fmt.Fprintln(w, "\nParse errors:")
		for _, pe := range r.ParseErrors {
			fmt.Fprintf(w, "  - %s\n", pe)
		}
	}

	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "\nNo findings reported.")
		return
	}

	fmt.Fprintln(w, "\nFindings:")
	for _, f := range r.Findings {
		loc := fmt.Sprintf("%s:%d:%d", f.File, f.Line, f.Column)
		if f.Function != "" {
			loc += " (" + f.Function + ")"
		}
		fmt.Fprintf(w, "  [%s] %s %s\n", f.Severity, f.RuleID, loc)
		fmt.Fprintf(w, "    %s\n", f.Message)
		fmt.Fprintf(w, "    Fix: %s\n", f.Remediation)
	}
}

func parseSeverity(s string) (analyzer.Severity, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return analyzer.SeverityCritical, true
	case "HIGH":
		return analyzer.SeverityHigh, true
	case "MEDIUM":
		return analyzer.SeverityMedium, true
	case "LOW":
		return analyzer.SeverityLow, true
	case "INFO":
		return analyzer.SeverityInfo, true
	default:
		return "", false
	}
}

func splitPositionalAndFlags(args []string, flagsWithVal map[string]bool) (string, []string) {
	var target string
	var flags []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && flagsWithVal[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		if target == "" {
			target = a
		} else {
			flags = append(flags, a)
		}
	}
	return target, flags
}

func shellQuote(s string) string {
	if s == "" {
		return `""`
	}
	safe := true
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '/' || r == '.' || r == ':' || r == '-' || r == '_' || r == '@') {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}
