package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIScanFormatsAndFailOn(t *testing.T) {
	vuln := filepath.Join("testdata", "vulnerable")
	hard := filepath.Join("testdata", "hardened")

	var out, errBuf bytes.Buffer
	code := run([]string{"scan", vuln, "--format", "text", "--fail-on", "critical"}, strings.NewReader(""), &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 on vulnerable --fail-on critical, got %d (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "CC-001") || !strings.Contains(out.String(), "Grade: F") {
		t.Fatalf("unexpected text output:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"scan", hard, "--format", "json", "--fail-on", "low"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 on hardened --fail-on low, got %d (stdout=%s stderr=%s)", code, out.String(), errBuf.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json output: %v", err)
	}
	if parsed["grade"] != "A" {
		t.Fatalf("expected grade A, got %v", parsed["grade"])
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{"scan", vuln, "--format", "sarif"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 without --fail-on, got %d", code)
	}
	if !strings.Contains(out.String(), `"version": "2.1.0"`) {
		t.Fatalf("expected SARIF 2.1.0 output")
	}
}

func TestCLIAttestCmd(t *testing.T) {
	hard := filepath.Join("testdata", "hardened")
	var out, errBuf bytes.Buffer
	code := run([]string{"attest-cmd", hard, "--pkg-path", "gno.land/r/nym-khanglvm001/crosscheck"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("attest-cmd failed: code=%d stderr=%s", code, errBuf.String())
	}
	s := out.String()
	for _, want := range []string{
		"gnokey maketx call -pkgpath gno.land/r/nym-khanglvm001/crosscheck -func SubmitAttestation",
		"-args gno.land/r/nym-khanglvm001/crosscheck",
		"-chainid onyx-1",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("attest-cmd output missing %q:\n%s", want, s)
		}
	}
}
