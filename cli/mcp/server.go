package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/khanglvm/crosscheck/cli/analyzer"
)

const protocolVersion = "2024-11-05"

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// Server serves CrossCheck static analysis tools over JSON-RPC 2.0 stdio (MCP).
type Server struct {
	in  io.Reader
	out io.Writer
}

// NewServer constructs an MCP stdio server bound to in/out streams.
func NewServer(in io.Reader, out io.Writer) *Server {
	return &Server{in: in, out: out}
}

// Serve runs the JSON-RPC 2.0 loop until EOF.
func (s *Server) Serve() error {
	scanner := bufio.NewScanner(s.in)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(s.out)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}
		resp := s.handle(req)
		if resp == nil {
			continue // notification
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func (s *Server) handle(req rpcRequest) *rpcResponse {
	// Notifications have no id and expect no response.
	if strings.HasPrefix(req.Method, "notifications/") {
		return nil
	}
	switch req.Method {
	case "initialize":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "crosscheck",
					"version": analyzer.ToolVersion,
				},
			},
		}
	case "ping":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}
	case "tools/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": toolDefinitions(),
			},
		}
	case "tools/call":
		var params toolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid params: " + err.Error()},
			}
		}
		res, isErr := dispatchTool(params.Name, params.Arguments)
		payload, _ := json.MarshalIndent(res, "", "  ")
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{
					{
						"type": "text",
						"text": string(payload),
					},
				},
				"isError": isErr,
			},
		}
	default:
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

func toolDefinitions() []toolDef {
	return []toolDef{
		{
			Name:        "scan_gno_path",
			Description: "Run CrossCheck AST static security analysis (CC-001 through CC-008) on a Gno realm or package path, or directly on raw Gno source code.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{
						"type":        "string",
						"description": "Local path to a .gno file or directory to scan.",
					},
					"source": map[string]any{
						"type":        "string",
						"description": "Optional raw .gno source code to scan in memory when path is omitted.",
					},
					"module_path": map[string]any{
						"type":        "string",
						"description": "Optional module path (e.g. gno.land/r/user/app) when scanning raw source.",
					},
				},
			},
		},
		{
			Name:        "estimate_storage_deposit",
			Description: "Estimate Onyx storage deposit requirements (100 ugnot/byte) for deploying a Gno package or realm and storing AVL tree / slice entries.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{
						"type":        "string",
						"description": "Local path to a .gno file or package directory.",
					},
					"source": map[string]any{
						"type":        "string",
						"description": "Optional raw .gno source code when path is omitted.",
					},
				},
			},
		},
		{
			Name:        "explain_rule",
			Description: "Explain one CrossCheck security rule (CC-001 through CC-008) with rationale, remediation, and Gno v1.8.1-rc.1 fix example, or list all rules when rule_id is omitted.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"rule_id": map[string]any{
						"type":        "string",
						"description": "Rule identifier such as CC-001 or CC-002. Omit to list all 8 rules.",
					},
				},
			},
		},
	}
}

func dispatchTool(name string, args map[string]any) (any, bool) {
	strArg := func(k string) string {
		if args == nil {
			return ""
		}
		v, _ := args[k].(string)
		return strings.TrimSpace(v)
	}

	switch name {
	case "scan_gno_path":
		p := strArg("path")
		src := strArg("source")
		mod := strArg("module_path")
		if p != "" {
			rep, err := analyzer.ScanPath(p)
			if err != nil {
				return map[string]string{"error": err.Error()}, true
			}
			return rep, false
		}
		if src != "" {
			if mod == "" {
				mod = "gno.land/r/snippet/audit"
			}
			rep, err := analyzer.ScanSource("snippet.gno", mod, src)
			if err != nil {
				return map[string]string{"error": err.Error()}, true
			}
			return rep, false
		}
		return map[string]string{"error": "provide either path or source"}, true

	case "estimate_storage_deposit":
		p := strArg("path")
		src := strArg("source")
		var rep *analyzer.Report
		var err error
		if p != "" {
			rep, err = analyzer.ScanPath(p)
		} else if src != "" {
			rep, err = analyzer.ScanSource("snippet.gno", "gno.land/r/snippet/storage", src)
		} else {
			return map[string]string{"error": "provide either path or source"}, true
		}
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		return map[string]any{
			"target":        rep.Target,
			"module_path":   rep.ModulePath,
			"files_scanned": rep.FilesScanned,
			"storage":       rep.Storage,
		}, false

	case "explain_rule":
		id := strArg("rule_id")
		if id == "" {
			return map[string]any{"rules": analyzer.AllRules()}, false
		}
		spec, ok := analyzer.FindRule(id)
		if !ok {
			return map[string]string{"error": fmt.Sprintf("unknown rule_id %q (valid: CC-001 through CC-008)", id)}, true
		}
		return spec, false

	default:
		return map[string]string{"error": "unknown tool: " + name}, true
	}
}
