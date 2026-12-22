use snm_app::assistant::glossary::embedded_glossary;
use snm_app::assistant::playbooks::embedded_playbooks;

fn main() {
    let mut failed = false;
    match embedded_playbooks() {
        Ok(cards) => {
            println!("playbook lint passed: {} cards", cards.len());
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
