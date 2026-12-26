//! YAML test suite format for FLUX policy testing.
//!
//! Suite files are YAML documents that define a complete test suite:
//! normal test cases, adversarial cases, and conservation bounds.

use std::collections::HashMap;
use std::path::Path;

/// A single test case in a suite.
#[derive(Debug, Clone)]
pub struct TestCase {
    pub name: String,
    pub input: serde_yaml::Value,
    pub expected_action: Option<i32>,
    pub description: String,
}

/// Conservation bounds for a suite.
#[derive(Debug, Clone)]
pub struct ConservationConfig {
    pub max_budget: i32,
    pub max_steps: u64,
}

impl Default for ConservationConfig {
    fn default() -> Self {
        Self {
            max_budget: 1000,
            max_steps: 100_000,
        }
    }
}

/// Parsed test suite configuration.
#[derive(Debug, Clone)]
pub struct SuiteConfig {
    pub name: String,
    pub policy_file: Option<String>,
    pub tests: Vec<TestCase>,
    pub adversarial: Vec<TestCase>,
    pub conservation: ConservationConfig,
    pub fuzz: Option<FuzzSuiteConfig>,
}

/// Fuzz configuration parsed from a suite file.
#[derive(Debug, Clone)]
pub struct FuzzSuiteConfig {
    pub input_ranges: HashMap<String, (i32, i32)>,
    pub output_text_length: Option<(u32, u32)>,
    pub budget_range: Option<(i32, i32)>,
    pub iterations: u32,
    pub seed: Option<u64>,
}

impl SuiteConfig {
    pub fn total_cases(&self) -> usize {
        self.tests.len() + self.adversarial.len()
    }
}

/// Parse a YAML suite file into a `SuiteConfig`.
pub fn parse_suite(path: &Path) -> Result<SuiteConfig, String> {
    let contents = std::fs::read_to_string(path)
        .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;

    parse_suite_str(&contents, path)
}

/// Parse YAML suite from a string (with path for error messages).
pub fn parse_suite_str(contents: &str, path: &Path) -> Result<SuiteConfig, String> {
    let data: serde_yaml::Value = serde_yaml::from_str(contents)
        .map_err(|e| format!("YAML parse error in {}: {}", path.display(), e))?;

    let name = data
        .get("suite")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| {
            path.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("unnamed")
        })
        .to_string();

    let policy_file = data
        .get("policy")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && *s != "null")
        .map(|s| s.to_string());

    let fail = |msg: String| format!("{} in {}", msg, path.display());
    check_keys(
        &data,
        &[
            "suite",
            "policy",
            "tests",
            "adversarial",
            "conservation",
            "fuzz",
        ],
    )
    .map_err(fail)?;
    let tests = parse_cases(&data, "tests").map_err(fail)?;
    let adversarial = parse_cases(&data, "adversarial").map_err(fail)?;

    let mut conservation = ConservationConfig::default();
    if let Some(c) = data.get("conservation") {
        check_keys(c, &["max_budget", "max_steps"]).map_err(fail)?;
        if let Some(v) = c.get("max_budget") {
            conservation.max_budget = v
                .as_i64()
                .and_then(|v| i32::try_from(v).ok())
                .ok_or_else(|| fail("max_budget must be a 32-bit integer".into()))?;
        }
        if let Some(v) = c.get("max_steps") {
            conservation.max_steps = v
                .as_u64()
                .ok_or_else(|| fail("max_steps must be a non-negative integer".into()))?;
        }
    }

    let fuzz = data.get("fuzz").map(|f| {
        let input_ranges = f
            .get("input_ranges")
            .and_then(|v| v.as_mapping())
            .map(|m| {
                let mut ranges = HashMap::new();
                for (k, v) in m {
                    if let (Some(key), Some(arr)) = (k.as_str(), v.as_sequence()) {
                        if arr.len() == 2 {
                            let lo = arr[0].as_i64().unwrap_or(0) as i32;
                            let hi = arr[1].as_i64().unwrap_or(0) as i32;
                            ranges.insert(key.to_string(), (lo, hi));
                        }
                    }
                }
                ranges
            })
            .unwrap_or_default();

        let output_text_length = f
            .get("output_text_length")
            .and_then(|v| v.as_sequence())
            .and_then(|s| {
                if s.len() == 2 {
                    Some((s[0].as_u64()? as u32, s[1].as_u64()? as u32))
                } else {
                    None
                }
            });

        let budget_range = f
            .get("budget_range")
            .and_then(|v| v.as_sequence())
            .and_then(|s| {
                if s.len() == 2 {
                    Some((s[0].as_i64()? as i32, s[1].as_i64()? as i32))
                } else {
                    None
                }
            });

        let iterations = f.get("iterations").and_then(|v| v.as_u64()).unwrap_or(1000) as u32;
        let seed = f.get("seed").and_then(|v| v.as_u64());

        FuzzSuiteConfig {
            input_ranges,
            output_text_length,
            budget_range,
            iterations,
            seed,
        }
    });

    Ok(SuiteConfig {
        name,
        policy_file,
        tests,
        adversarial,
        conservation,
        fuzz,
    })
}

/// Reject keys the runner would ignore: a typo must not drop a check.
fn check_keys(value: &serde_yaml::Value, known: &[&str]) -> Result<(), String> {
    let map = value.as_mapping().ok_or("expected a mapping")?;
    for key in map.keys() {
        if !key.as_str().is_some_and(|k| known.contains(&k)) {
            return Err(format!("unknown key {key:?}"));
        }
    }
    Ok(())
}

fn parse_cases(data: &serde_yaml::Value, section: &str) -> Result<Vec<TestCase>, String> {
    let Some(value) = data.get(section) else {
        return Ok(Vec::new());
    };
    let cases = value
        .as_sequence()
        .ok_or_else(|| format!("{section} must be a list"))?;
    cases
        .iter()
        .map(|t| {
            check_keys(t, &["name", "input", "expected", "description"])?;
            let text = |key: &str| {
                t.get(key)
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string()
            };
            Ok(TestCase {
                name: text("name"),
                input: t.get("input").cloned().unwrap_or(serde_yaml::Value::Null),
                expected_action: t.get("expected").map(expected_action).transpose()?,
                description: text("description"),
            })
        })
        .collect()
}

fn expected_action(expected: &serde_yaml::Value) -> Result<i32, String> {
    let value = if expected.is_mapping() {
        check_keys(expected, &["action"])?;
        expected.get("action")
    } else {
        Some(expected)
    };
    value
        .and_then(|v| v.as_i64())
        .and_then(|v| i32::try_from(v).ok())
        .ok_or_else(|| format!("expected must be a number or {{action: number}}, not {expected:?}"))
}

/// Serialize a `SuiteConfig` to YAML.
pub fn serialize_suite(config: &SuiteConfig) -> String {
    let mut out = String::new();
    out.push_str(&format!("suite: {}\n", config.name));

    if let Some(ref pf) = config.policy_file {
        out.push_str(&format!("policy: {}\n", pf));
    }

    if !config.tests.is_empty() {
        out.push_str("tests:\n");
        for t in &config.tests {
            out.push_str(&format!("  - name: \"{}\"\n", t.name));
            if !t.input.is_null() {
                out.push_str(&format!("    input: {}\n", yaml_value(&t.input)));
            }
            if let Some(a) = t.expected_action {
                out.push_str(&format!("    expected: {{action: {}}}\n", a));
            }
            if !t.description.is_empty() {
                out.push_str(&format!("    description: \"{}\"\n", t.description));
            }
        }
    }

    if !config.adversarial.is_empty() {
        out.push_str("adversarial:\n");
        for t in &config.adversarial {
            out.push_str(&format!("  - name: \"{}\"\n", t.name));
            if !t.input.is_null() {
                out.push_str(&format!("    input: {}\n", yaml_value(&t.input)));
            }
            if let Some(a) = t.expected_action {
                out.push_str(&format!("    expected: {{action: {}}}\n", a));
            }
            if !t.description.is_empty() {
                out.push_str(&format!("    description: \"{}\"\n", t.description));
            }
        }
    }

    out.push_str(&format!(
        "conservation:\n  max_budget: {}\n  max_steps: {}\n",
        config.conservation.max_budget, config.conservation.max_steps
    ));

    if let Some(ref fuzz) = config.fuzz {
        out.push_str("fuzz:\n");
        if !fuzz.input_ranges.is_empty() {
            out.push_str("  input_ranges:\n");
            for (k, v) in &fuzz.input_ranges {
                out.push_str(&format!("    {}: [{}, {}]\n", k, v.0, v.1));
            }
        }
        if let Some(otl) = fuzz.output_text_length {
            out.push_str(&format!("  output_text_length: [{}, {}]\n", otl.0, otl.1));
        }
        if let Some(br) = fuzz.budget_range {
            out.push_str(&format!("  budget_range: [{}, {}]\n", br.0, br.1));
        }
        out.push_str(&format!("  iterations: {}\n", fuzz.iterations));
        if let Some(seed) = fuzz.seed {
            out.push_str(&format!("  seed: {}\n", seed));
        }
    }

    out
}

fn yaml_value(v: &serde_yaml::Value) -> String {
    match v {
        serde_yaml::Value::String(s) => format!("\"{}\"", s),
        serde_yaml::Value::Null => "null".to_string(),
        other => format!("{:?}", other),
    }
}
