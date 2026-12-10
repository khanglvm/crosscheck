package mcp

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPStdioRoundTrips(t *testing.T) {
	vulnDir := filepath.Join("..", "testdata", "vulnerable")

	reqs := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"scan_gno_path","arguments":{"path":` + mustJSON(vulnDir) + `}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"estimate_storage_deposit","arguments":{"path":` + mustJSON(vulnDir) + `}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"explain_rule","arguments":{"rule_id":"CC-002"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"explain_rule","arguments":{"rule_id":"CC-999"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"unknown/method"}`,
	}

	var out bytes.Buffer
	srv := NewServer(strings.NewReader(strings.Join(reqs, "\n")+"\n"), &out)
	if err := srv.Serve(); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	// 8 responses (notification emits nothing).
	if len(lines) != 8 {
		t.Fatalf("expected 8 JSON-RPC responses, got %d:\n%s", len(lines), out.String())
	}

	var r1 map[string]any
	_ = json.Unmarshal([]byte(lines[0]), &r1)
	res1 := r1["result"].(map[string]any)
	if res1["protocolVersion"] != protocolVersion {
		t.Fatalf("unexpected protocolVersion: %v", res1["protocolVersion"])
	}

	var r3 map[string]any
	_ = json.Unmarshal([]byte(lines[2]), &r3)
	tools := r3["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 3 {
		t.Fatalf("expected 3 MCP tools, got %d", len(tools))
	}

	var r4 map[string]any
	_ = json.Unmarshal([]byte(lines[3]), &r4)
	res4 := r4["result"].(map[string]any)
	if res4["isError"] != false {
		t.Fatalf("scan_gno_path returned error: %v", res4)
	}
	text4 := res4["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text4, `"rule_id": "CC-001"`) || !strings.Contains(text4, `"grade": "F"`) {
		t.Fatalf("unexpected scan_gno_path output: %s", text4)
	}

	var r5 map[string]any
	_ = json.Unmarshal([]byte(lines[4]), &r5)
	text5 := r5["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text5, `"deposit_rate_ugnot_per_byte": 100`) {
		t.Fatalf("unexpected storage estimate output: %s", text5)
	}

	var r6 map[string]any
	_ = json.Unmarshal([]byte(lines[5]), &r6)
	text6 := r6["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text6, `"id": "CC-002"`) {
		t.Fatalf("unexpected explain_rule output: %s", text6)
	}

	var r7 map[string]any
	_ = json.Unmarshal([]byte(lines[6]), &r7)
	if r7["result"].(map[string]any)["isError"] != true {
		t.Fatalf("expected isError=true for CC-999")
	}

	var r8 map[string]any
	_ = json.Unmarshal([]byte(lines[7]), &r8)
	if r8["error"] == nil {
		t.Fatalf("expected JSON-RPC error for unknown/method")
	}
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
