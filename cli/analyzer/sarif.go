package analyzer

import "encoding/json"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool        `json:"tool"`
	Results    []sarifResult    `json:"results"`
	Properties map[string]any   `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	ShortDescription sarifMessage    `json:"shortDescription"`
	FullDescription  sarifMessage    `json:"fullDescription"`
	Help             sarifMessage    `json:"help"`
	DefaultConfig    sarifRuleConfig `json:"defaultConfiguration"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

func sarifLevel(sev Severity) string {
	switch sev {
	case SeverityCritical, SeverityHigh:
		return "error"
	case SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

// ToSARIF serializes a Report as SARIF 2.1.0 for GitHub Code Scanning.
func ToSARIF(r *Report) ([]byte, error) {
	all := AllRules()
	rules := make([]sarifRule, 0, len(all))
	for _, spec := range all {
		rules = append(rules, sarifRule{
			ID:               spec.ID,
			Name:             spec.Name,
			ShortDescription: sarifMessage{Text: spec.Summary},
			FullDescription:  sarifMessage{Text: spec.Rationale},
			Help:             sarifMessage{Text: spec.Remediation},
			DefaultConfig:    sarifRuleConfig{Level: sarifLevel(spec.Severity)},
		})
	}

	results := make([]sarifResult, 0, len(r.Findings))
	for _, f := range r.Findings {
		line := f.Line
		if line < 1 {
			line = 1
		}
		col := f.Column
		if col < 1 {
			col = 1
		}
		results = append(results, sarifResult{
			RuleID:  f.RuleID,
			Level:   sarifLevel(f.Severity),
			Message: sarifMessage{Text: f.Message + " Remediation: " + f.Remediation},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: f.File},
					Region: sarifRegion{
						StartLine:   line,
						StartColumn: col,
					},
				},
			}},
		})
	}

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "CrossCheck",
					Version:        r.ToolVersion,
					InformationURI: "https://github.com/khanglvm/crosscheck",
					Rules:          rules,
				},
			},
			Results: results,
			Properties: map[string]any{
				"sourceHash": r.SourceHash,
				"reportHash": r.ReportHash,
				"grade":      r.Grade,
			},
		}},
	}
	return json.MarshalIndent(log, "", "  ")
}
