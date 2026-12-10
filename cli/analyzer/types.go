package analyzer

// ToolVersion identifies this CrossCheck CLI release in reports and attestations.
const ToolVersion = "0.1.0"

// OnyxStoragePriceUgnotPerByte is the Onyx testnet storage deposit rate.
const OnyxStoragePriceUgnotPerByte int64 = 100

// Severity represents a static security finding level.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

// SeverityRank returns an integer rank for fail-on threshold comparisons.
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	case SeverityInfo:
		return 0
	default:
		return -1
	}
}

// RuleSpec documents one static security rule for CLI help, SARIF, and MCP explain_rule.
type RuleSpec struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	Summary     string   `json:"summary"`
	Rationale   string   `json:"rationale"`
	Remediation string   `json:"remediation"`
	ExampleFix  string   `json:"example_fix"`
}

// Finding is a single AST-verified security issue in a .gno file.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	RuleName    string   `json:"rule_name"`
	Severity    Severity `json:"severity"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Column      int      `json:"column"`
	Function    string   `json:"function,omitempty"`
	Message     string   `json:"message"`
	Remediation string   `json:"remediation"`
}

// SeverityCounts summarizes finding totals by severity.
type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

// Total returns the total number of findings across all levels.
func (c SeverityCounts) Total() int {
	return c.Critical + c.High + c.Medium + c.Low + c.Info
}

// Grade returns A, B, C, D, or F using the same rubric as gno.land/p/nym-khanglvm001/auditcheck/v0.
func (c SeverityCounts) Grade() string {
	switch {
	case c.Critical > 0:
		return "F"
	case c.High >= 2:
		return "D"
	case c.High == 1:
		return "C"
	case c.Medium > 0:
		return "B"
	default:
		return "A"
	}
}

// StorageEstimate models Onyx 100 ugnot/byte deployment and state growth costs.
type StorageEstimate struct {
	SourceBytes            int64  `json:"source_bytes"`
	DeployDepositUgnot     int64  `json:"deploy_deposit_ugnot"`
	DeployDepositGNOT      string `json:"deploy_deposit_gnot"`
	AVLTreeCount           int    `json:"avl_tree_count"`
	PackageMapSliceCount   int    `json:"package_map_slice_count"`
	EstBytesPerEntry       int64  `json:"est_bytes_per_entry"`
	EstUgnotPerEntry       int64  `json:"est_ugnot_per_entry"`
	UnboundedStringFields  int    `json:"unbounded_string_fields"`
	DepositRateUgnotPerB   int64  `json:"deposit_rate_ugnot_per_byte"`
}

// Report is the deterministic output of scanning a directory or file.
type Report struct {
	ToolVersion   string          `json:"tool_version"`
	Target        string          `json:"target"`
	ModulePath    string          `json:"module_path,omitempty"`
	FilesScanned  int             `json:"files_scanned"`
	SourceHash    string          `json:"source_hash"`
	ReportHash    string          `json:"report_hash"`
	Grade         string          `json:"grade"`
	Counts        SeverityCounts  `json:"counts"`
	Storage       StorageEstimate `json:"storage"`
	Findings      []Finding       `json:"findings"`
	ParseErrors   []string        `json:"parse_errors,omitempty"`
}
