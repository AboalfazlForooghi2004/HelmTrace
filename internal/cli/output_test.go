package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestScanJSONOutputIsValidAndKeepsExitCode(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"scan", "../../testdata/charts/gate2", "-o", "json"}, &out, &errBuf)
	if code != ExitFindings {
		t.Fatalf("expected exit %d for gate2 findings, got %d; stderr=%s", ExitFindings, code, errBuf.String())
	}
	var doc struct {
		SchemaVersion int `json:"schemaVersion"`
		Target        struct {
			Mode string `json:"mode"`
		} `json:"target"`
		Summary struct {
			Result string `json:"result"`
			Total  int    `json:"total"`
		} `json:"summary"`
		Findings []struct {
			RuleID string `json:"ruleId"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("stdout is not one JSON document: %v\n%s", err, out.String())
	}
	if doc.SchemaVersion != 1 || doc.Target.Mode != "scan" || doc.Summary.Result != "findings" {
		t.Fatalf("unexpected document header: %+v", doc)
	}
	if doc.Summary.Total == 0 || doc.Summary.Total != len(doc.Findings) {
		t.Fatalf("summary.total=%d findings=%d", doc.Summary.Total, len(doc.Findings))
	}
	found := false
	for _, f := range doc.Findings {
		if f.RuleID == "HT-SVC-002" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected the documented HT-SVC-002 fixture finding")
	}
}

func TestOutputFlagRejectsUnknownFormat(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Execute([]string{"scan", "../../testdata/charts/gate2", "--output", "yaml"}, &out, &errBuf)
	if code != ExitUsage {
		t.Fatalf("expected usage exit %d, got %d", ExitUsage, code)
	}
	if out.Len() != 0 || !strings.Contains(errBuf.String(), "must be one of text, json") {
		t.Fatalf("stdout=%q stderr=%q", out.String(), errBuf.String())
	}
}

func TestOutputDefaultsToText(t *testing.T) {
	var out, errBuf bytes.Buffer
	Execute([]string{"scan", "../../testdata/charts/gate2", "--no-color"}, &out, &errBuf)
	if !strings.HasPrefix(out.String(), "HelmTrace Scan Report") {
		t.Fatalf("default output must stay the text report, got %q", out.String()[:min(80, out.Len())])
	}
}
