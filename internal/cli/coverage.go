package cli

import (
	"fmt"
	"strings"

	"github.com/helmtrace/helmtrace/internal/collector/manifest"
	"github.com/helmtrace/helmtrace/internal/findings"
)

// renderCoverageChecks reports whether Helm hooks and CRDs were included in the
// local static render. They are informational coverage checks; both resource
// classes are analyzed like any other rendered manifest.
func renderCoverageChecks(inv *manifest.Inventory) []findings.CheckResult {
	hooks, crds := 0, 0
	if inv != nil {
		for _, r := range inv.Resources {
			if r.Source.Hook {
				hooks++
			}
			if strings.EqualFold(strings.TrimSpace(r.Kind), "CustomResourceDefinition") {
				crds++
			}
		}
	}

	hookReason := "no Helm hook resources found in rendered templates"
	if hooks > 0 {
		hookReason = fmt.Sprintf("included %d Helm hook %s from rendered templates in static analysis; hooks are never executed", hooks, pluralWord(hooks, "resource", "resources"))
	}
	crdReason := "no CRD resources found in chart crds/ directories"
	if crds > 0 {
		crdReason = fmt.Sprintf("included %d CRD %s from chart crds/ directories in static analysis; CRDs are never installed", crds, pluralWord(crds, "resource", "resources"))
	}

	return []findings.CheckResult{
		{Name: "hooks-coverage", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Required: false, Reason: hookReason},
		{Name: "crds-coverage", Status: findings.CheckCompleted, VerificationMethod: findings.VerificationStatic, Required: false, Reason: crdReason},
	}
}

func pluralWord(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}
