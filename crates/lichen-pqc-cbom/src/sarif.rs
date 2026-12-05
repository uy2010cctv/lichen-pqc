use lichen_pqc_core::{AuditBundle, TOOL_NAME, TOOL_VERSION};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Generates a SARIF 2.1.0 JSON report compatible with GitHub Code Scanning and CI pipelines.
pub fn to_sarif_2_1_0(bundle: &AuditBundle) -> Value {
    let mut rules_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::new();

    for f in &bundle.findings {
        rules_map.entry(f.rule_id.clone()).or_insert_with(|| {
            json!({
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": { "text": f.title },
                "fullDescription": { "text": f.detail },
                "help": { "text": f.remediation },
                "defaultConfiguration": { "level": f.severity.sarif_level() },
                "properties": {
                    "tags": ["security", "cryptography", "post-quantum", "cbom"]
                }
            })
        });

        let mut region = serde_json::Map::new();
        region.insert("startLine".to_string(), json!(f.line.unwrap_or(1)));

        results.push(json!({
            "ruleId": f.rule_id,
            "level": f.severity.sarif_level(),
            "message": {
                "text": format!("{} ({}): {} — {}", f.title, f.algorithm, f.detail, f.remediation)
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.location },
                        "region": Value::Object(region)
                    }
                }
            ],
            "properties": {
                "target": f.target,
                "algorithm": f.algorithm,
                "chrome_2027_affected": f.chrome_2027_affected,
                "ecc_256_affected": f.ecc_256_affected
            }
        }));
    }

    let rules: Vec<Value> = rules_map.into_values().collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://lichenagent.com/pqc/",
                        "rules": rules
                    }
                },
                "results": results
            }
        ]
    })
}

pub fn to_sarif_2_1_0_string(bundle: &AuditBundle) -> String {
    serde_json::to_string_pretty(&to_sarif_2_1_0(bundle)).unwrap_or_else(|_| "{}".to_string())
}
