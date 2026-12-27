use snm_app::assistant::glossary::embedded_glossary;
use snm_app::assistant::playbooks::{embedded_playbooks, macos_committed_note_list_counts};

fn main() {
    let mut failed = false;
    match embedded_playbooks() {
        Ok(cards) => {
            println!("playbook lint passed: {} cards", cards.len());
            let (flagged, reviewed_not_flagged) = macos_committed_note_list_counts();
            println!(
                "macOS flagged-card lint passed: {flagged} flagged, {reviewed_not_flagged} reviewed not flagged"
            );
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
