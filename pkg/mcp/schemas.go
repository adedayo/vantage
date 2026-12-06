package mcp

// Schemas returns draft 2020-12 JSON Schemas for Vantage's primary machine-
// readable documents: result, finding, cbom, and manifest.
func Schemas() map[string]map[string]any {
	return map[string]map[string]any{
		"result": {
			skSchema: jsonSchemaDraft20,
			skID:     "vantage://schema/result",
			skTitle:  "Vantage Assessment Result Envelope",
			skType:   skObject,
			skRequired: []string{
				fkSchemaVersion, fkTool, "targets", "summary", "findings",
			},
			skProperties: map[string]any{
				fkSchemaVersion: strProp(""),
				fkTool: map[string]any{
					skType:     skObject,
					skRequired: []string{fkName, fkVersion},
					skProperties: map[string]any{
						fkName:    strProp(""),
						fkVersion: strProp(""),
					},
				},
				"targets": strArrayProp(""),
				"summary": map[string]any{
					skType: skObject,
					skProperties: map[string]any{
						"critical": intProp(""),
						"high":     intProp(""),
						"medium":   intProp(""),
						"low":      intProp(""),
						"info":     intProp(""),
						"total":    intProp(""),
						"grade":    strProp(""),
					},
				},
				"findings": map[string]any{skType: skArray, skItems: map[string]any{"$ref": "vantage://schema/finding"}},
				"checks":   map[string]any{skType: skArray},
				"errors":   map[string]any{skType: skArray},
			},
		},
		"finding": {
			skSchema: jsonSchemaDraft20,
			skID:     "vantage://schema/finding",
			skTitle:  "Vantage Finding",
			skType:   skObject,
			skRequired: []string{
				"id", fkCheck, "target", "severity", "confidence", skTitle,
			},
			skProperties: map[string]any{
				"id":          map[string]any{skType: skString, "pattern": "^SURF-[A-Z0-9]+-[0-9]{3}$"},
				fkCheck:       strProp(""),
				"target":      strProp(""),
				"severity":    enumProp([]string{"info", "low", "medium", "high", "critical"}, ""),
				"confidence":  enumProp([]string{"low", "medium", "high"}, ""),
				skTitle:       strProp(""),
				skDescription: strProp(""),
				"remediation": strProp(""),
				"evidence":    map[string]any{skType: skArray},
				"references":  strArrayProp(""),
			},
		},
		"cbom": {
			skSchema: jsonSchemaDraft20,
			skID:     "vantage://schema/cbom",
			skTitle:  "CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)",
			skType:   skObject,
			skRequired: []string{
				"bomFormat", "specVersion", fkVersion, "metadata", "components",
			},
			skProperties: map[string]any{
				"bomFormat":   map[string]any{skType: skString, "const": "CycloneDX"},
				"specVersion": map[string]any{skType: skString, "const": "1.6"},
				fkVersion:     intProp(""),
				"metadata":    map[string]any{skType: skObject},
				"components":  map[string]any{skType: skArray},
			},
		},
		"manifest": {
			skSchema: jsonSchemaDraft20,
			skID:     "vantage://schema/manifest",
			skTitle:  "Vantage Agent Capability Manifest",
			skType:   skObject,
			skRequired: []string{
				fkSchemaVersion, fkTool, "safety", "formats", "exit_codes", "commands",
			},
			skProperties: map[string]any{
				fkSchemaVersion: strProp(""),
				fkTool:          map[string]any{skType: skObject},
				"safety":        map[string]any{skType: skObject},
				"formats":       strArrayProp(""),
				"pqc_policies":  strArrayProp(""),
				"exit_codes":    map[string]any{skType: skObject},
				"commands":      map[string]any{skType: skArray},
				"recipes":       map[string]any{skType: skArray},
			},
		},
	}
}
