use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct FeatureFile {
    pub title: String,
    pub scenarios: Vec<Scenario>,
}

#[derive(Clone, Debug)]
pub struct Scenario {
    pub name: String,
    pub steps: Vec<String>,
}

pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crate manifest must be below the workspace root")
        .to_path_buf()
}

pub fn load(relative_path: &str) -> FeatureFile {
    let path = workspace_root().join(relative_path);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    parse(&text).unwrap_or_else(|error| panic!("invalid {}: {error}", path.display()))
}

pub fn scenario(relative_path: &str, name: &str) -> Scenario {
    let feature = load(relative_path);
    assert!(
        !feature.title.trim().is_empty(),
        "feature title missing from {relative_path}"
    );
    feature
        .scenarios
        .into_iter()
        .find(|scenario| scenario.name == name)
        .unwrap_or_else(|| panic!("scenario '{name}' missing from {relative_path}"))
}

pub fn assert_exact_scenarios(relative_path: &str, expected: &[&str]) {
    let scenarios = load(relative_path);
    let actual = scenarios
        .scenarios
        .iter()
        .map(|scenario| scenario.name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        actual, expected,
        "scenario mapping drift in {relative_path}"
    );
}

fn parse(text: &str) -> Result<FeatureFile, String> {
    let mut title = None;
    let mut scenarios = Vec::new();
    let mut current: Option<Scenario> = None;
    for (line_number, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(value) = line.strip_prefix("Feature:") {
            if title.replace(value.trim().to_string()).is_some() {
                return Err(format!("line {} repeats Feature", line_number + 1));
            }
            continue;
        }
        if title.is_none() {
            return Err(format!("line {} appears before Feature", line_number + 1));
        }
        if let Some(value) = line.strip_prefix("Scenario:") {
            if let Some(done) = current.take() {
                validate_scenario(&done)?;
                scenarios.push(done);
            }
            let name = value.trim();
            if name.is_empty() {
                return Err(format!(
                    "line {} has an empty Scenario name",
                    line_number + 1
                ));
            }
            current = Some(Scenario {
                name: name.to_string(),
                steps: Vec::new(),
            });
            continue;
        }
        let is_step = ["Given ", "When ", "Then ", "And ", "But "]
            .iter()
            .any(|prefix| line.starts_with(prefix));
        if current.is_none() {
            if is_step {
                return Err(format!(
                    "line {} has a step before Scenario",
                    line_number + 1
                ));
            }
            // Conventional feature-file narrative between the Feature header
            // and the first Scenario is documentation, not executable behaviour.
            continue;
        }
        if !is_step {
            return Err(format!(
                "line {} is not a Scenario step inside behaviour text: {line}",
                line_number + 1
            ));
        }
        let Some(scenario) = current.as_mut() else {
            unreachable!("current scenario checked above")
        };
        for jargon in [
            "NFQUEUE",
            "Slint",
            "SQLite",
            "database",
            "mutex",
            "function",
            "API",
            "FST",
            "daemon IPC",
        ] {
            if line.contains(jargon) {
                return Err(format!(
                    "line {} uses implementation jargon '{jargon}' in behaviour text",
                    line_number + 1
                ));
            }
        }
        scenario.steps.push(line.to_string());
    }
    if let Some(done) = current.take() {
        validate_scenario(&done)?;
        scenarios.push(done);
    }
    let title = title
        .filter(|title| !title.is_empty())
        .ok_or("missing Feature")?;
    if scenarios.is_empty() {
        return Err("feature has no scenarios".into());
    }
    let mut names = std::collections::BTreeSet::new();
    for scenario in &scenarios {
        if !names.insert(scenario.name.as_str()) {
            return Err(format!("duplicate scenario name '{}'", scenario.name));
        }
    }
    Ok(FeatureFile { title, scenarios })
}

fn validate_scenario(scenario: &Scenario) -> Result<(), String> {
    let joined = scenario.steps.join("\n");
    for required in ["Given ", "When ", "Then "] {
        if !scenario.steps.iter().any(|step| step.starts_with(required)) {
            return Err(format!(
                "scenario '{}' lacks a {}step",
                scenario.name,
                required.trim_end()
            ));
        }
    }
    if scenario.steps.len() < 3 || joined.len() < 40 {
        return Err(format!(
            "scenario '{}' is too small to document behaviour",
            scenario.name
        ));
    }
    Ok(())
}
