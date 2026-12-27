use snm_app::assistant::glossary::embedded_glossary;
use snm_app::assistant::playbooks::{PlaybookSet, embedded_playbooks, macos_flagged_cards_report};
use std::path::Path;

fn macos_flagged_cards_lint(cards: &PlaybookSet) -> Result<usize, String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../macos-flagged-cards.txt");
    let expected = macos_flagged_cards_report(cards);
    let actual = std::fs::read_to_string(&path).map_err(|error| {
        format!(
            "macOS flagged-card lint failed: cannot read {}: {error}",
            path.display()
        )
    })?;
    if actual != expected {
        return Err(format!(
            "macOS flagged-card lint failed: {} is not the current deterministic flag-rule output",
            path.display()
        ));
    }
    Ok(expected.lines().count())
}

fn main() {
    let mut failed = false;
    match embedded_playbooks() {
        Ok(cards) => {
            println!("playbook lint passed: {} cards", cards.len());
            match macos_flagged_cards_lint(cards) {
                Ok(count) => {
                    println!("macOS flagged-card lint passed: {count} cards");
                }
                Err(error) => {
                    eprintln!("{error}");
                    failed = true;
                }
            }
        }
        Err(error) => {
            eprintln!("{error}");
            failed = true;
        }
    }
    match embedded_glossary() {
        Ok(glossary) => {
            println!("glossary lint passed: {} terms", glossary.len());
        }
        Err(error) => {
            eprintln!("{error}");
            failed = true;
        }
    }
    if failed {
        std::process::exit(1);
    }
}
