use std::process::Command;

fn sanitize_build_id(value: &str) -> String {
    let filtered: String = value
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
        .take(160)
        .collect();
    if filtered.is_empty() {
        "unknown".to_string()
    } else {
        filtered
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=SNM_SOURCE_BUILD_ID");
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    if let Ok(head) = std::fs::read_to_string("../../.git/HEAD")
        && let Some(reference) = head.trim().strip_prefix("ref: ")
        && !reference.is_empty()
        && reference
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '/' | '-' | '_' | '.'))
    {
        println!("cargo:rerun-if-changed=../../.git/{reference}");
    }
    let source = std::env::var("SNM_SOURCE_BUILD_ID")
        .ok()
        .unwrap_or_else(|| {
            Command::new("git")
                .args(["rev-parse", "--verify", "HEAD"])
                .output()
                .ok()
                .filter(|output| output.status.success())
                .and_then(|output| String::from_utf8(output.stdout).ok())
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "unknown".to_string())
        });
    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown-target".to_string());
    println!(
        "cargo:rustc-env=SNM_SOURCE_BUILD_ID={}",
        sanitize_build_id(&source)
    );
    println!(
        "cargo:rustc-env=SNM_TARGET_TRIPLE={}",
        sanitize_build_id(&target)
    );
}
