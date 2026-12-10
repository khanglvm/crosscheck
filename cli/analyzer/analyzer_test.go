package analyzer

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestVulnerableFixtureTriggersAllEightRules(t *testing.T) {
	rep, err := ScanPath(filepath.Join("..", "testdata", "vulnerable"))
	if err != nil {
		t.Fatalf("ScanPath vulnerable failed: %v", err)
	}
	if rep.FilesScanned != 1 {
		t.Fatalf("expected 1 file scanned, got %d", rep.FilesScanned)
	}
	if rep.Grade != "F" {
		t.Fatalf("expected grade F for vulnerable fixture, got %s", rep.Grade)
	}
	if len(rep.SourceHash) != 64 || len(rep.ReportHash) != 64 {
		t.Fatalf("expected 64-char sha256 digests, got source=%d report=%d", len(rep.SourceHash), len(rep.ReportHash))
	}

	seen := map[string]int{}
	for _, f := range rep.Findings {
		seen[f.RuleID]++
		if f.Line <= 0 {
			t.Errorf("finding %s has invalid line %d", f.RuleID, f.Line)
		}
		if f.Remediation == "" {
			t.Errorf("finding %s missing remediation", f.RuleID)
		}
	}

	want := []string{"CC-001", "CC-002", "CC-003", "CC-004", "CC-005", "CC-006", "CC-007", "CC-008"}
	for _, id := range want {
		if seen[id] == 0 {
			t.Errorf("expected rule %s to trigger on vulnerable fixture; seen=%v", id, seen)
		}
	}
}

func TestHardenedFixtureIsClean(t *testing.T) {
	rep, err := ScanPath(filepath.Join("..", "testdata", "hardened"))
	if err != nil {
		t.Fatalf("ScanPath hardened failed: %v", err)
	}
	if rep.Grade != "A" {
		t.Fatalf("expected grade A for hardened fixture, got %s (findings: %+v)", rep.Grade, rep.Findings)
	}
	if len(rep.Findings) != 0 {
		t.Fatalf("expected 0 findings on hardened fixture, got %d: %+v", len(rep.Findings), rep.Findings)
	}
	if rep.Storage.DeployDepositUgnot != rep.Storage.SourceBytes*OnyxStoragePriceUgnotPerByte {
		t.Fatalf("storage deposit mismatch: %+v", rep.Storage)
	}
}

func TestIndividualRules(t *testing.T) {
	cases := []struct {
		name   string
		ruleID string
		src    string
	}{
		{
			name:   "CC-001 missing cur realm",
			ruleID: "CC-001",
			src: `package r
var count int
func Bump() { count++ }
func Render(p string) string { return "" }`,
		},
		{
			name:   "CC-001 external realm call without cross",
			ruleID: "CC-001",
			src: `package r
import "gno.land/r/demo/bank"
func Forward(cur realm, to address) { bank.Transfer(to, 10) }
func Render(p string) string { return "" }`,
		},
		{
			name:   "CC-002 OriginCaller without direct call guard",
			ruleID: "CC-002",
			src: `package r
import "chain/runtime/unsafe"
var owner address
func AdminOp(cur realm) { if unsafe.OriginCaller() != owner { panic("no") } }
func Render(p string) string { return "" }`,
		},
		{
			name:   "CC-003 unbounded avl iteration",
			ruleID: "CC-003",
			src: `package r
import "gno.land/p/nt/avl/v0"
var t avl.Tree
func Render(p string) string {
	t.Iterate("", "", func(k string, v any) bool { return false })
	return ""
}`,
		},
		{
			name:   "CC-004 unchecked SendCoins",
			ruleID: "CC-004",
			src: `package r
import ("chain"; "chain/banker")
func Pay(cur realm, to address, amt int64) {
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	b.SendCoins(cur.Address(), to, chain.Coins{chain.NewCoin("ugnot", amt)})
}
func Render(p string) string { return "" }`,
		},
		{
			name:   "CC-005 time.Now in init",
			ruleID: "CC-005",
			src: `package r
import "time"
var ts time.Time
func init() { ts = time.Now() }
func Render(p string) string { return "" }`,
		},
		{
			name:   "CC-006 unbounded string stored in avl",
			ruleID: "CC-006",
			src: `package r
import "gno.land/p/nt/avl/v0"
var notes avl.Tree
func SaveNote(cur realm, id, note string) { notes.Set(id, note) }
func Render(p string) string { return "" }`,
		},
		{
			name:   "CC-007 unchecked coin multiplication",
			ruleID: "CC-007",
			src: `package r
func CalcFee(amount, rate int64) int64 { return amount * rate }
func Render(p string) string { return "" }`,
		},
		{
			name:   "CC-008 missing Render on realm",
			ruleID: "CC-008",
			src: `package r
var n int
func Get() int { return n }`,
		},
		{
			name:   "CC-008 unescaped markdown in Render",
			ruleID: "CC-008",
			src: `package r
import "strings"
type Item struct { Title string }
func Render(p string) string {
	var b strings.Builder
	it := Item{Title: p}
	b.WriteString("| " + it.Title + " |\n")
	return b.String()
}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := ScanSource("test.gno", "gno.land/r/test/mod", tc.src)
			if err != nil {
				t.Fatalf("ScanSource error: %v", err)
			}
			found := false
			for _, f := range rep.Findings {
				if f.RuleID == tc.ruleID {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected %s, got findings: %+v", tc.ruleID, rep.Findings)
			}
		})
	}
}

func TestSARIFOutputAndDeterministicDigest(t *testing.T) {
	dir := filepath.Join("..", "testdata", "vulnerable")
	r1, err := ScanPath(dir)
	if err != nil {
		t.Fatalf("first scan failed: %v", err)
	}
	r2, err := ScanPath(dir)
	if err != nil {
		t.Fatalf("second scan failed: %v", err)
	}
	if r1.SourceHash != r2.SourceHash || r1.ReportHash != r2.ReportHash {
		t.Fatalf("hashes are not deterministic: %+v vs %+v", r1, r2)
	}

	raw, err := ToSARIF(r1)
	if err != nil {
		t.Fatalf("ToSARIF failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", parsed["version"])
	}
	runs, ok := parsed["runs"].([]any)
	if !ok || len(runs) != 1 {
		t.Fatalf("expected 1 SARIF run, got %v", parsed["runs"])
	}
	run0 := runs[0].(map[string]any)
	results := run0["results"].([]any)
	if len(results) != len(r1.Findings) {
		t.Fatalf("SARIF results=%d != findings=%d", len(results), len(r1.Findings))
	}
}

func TestGradeAndFormatGNOT(t *testing.T) {
	if got := (SeverityCounts{}).Grade(); got != "A" {
		t.Fatalf("want A, got %s", got)
	}
	if got := (SeverityCounts{Medium: 1}).Grade(); got != "B" {
		t.Fatalf("want B, got %s", got)
	}
	if got := (SeverityCounts{High: 1}).Grade(); got != "C" {
		t.Fatalf("want C, got %s", got)
	}
	if got := (SeverityCounts{High: 2}).Grade(); got != "D" {
		t.Fatalf("want D, got %s", got)
	}
	if got := (SeverityCounts{Critical: 1}).Grade(); got != "F" {
		t.Fatalf("want F, got %s", got)
	}
	if got := FormatGNOT(1_500_000); got != "1.5 GNOT" {
		t.Fatalf("want 1.5 GNOT, got %s", got)
	}
	if got := FormatGNOT(100_000); got != "0.1 GNOT" {
		t.Fatalf("want 0.1 GNOT, got %s", got)
	}
}
