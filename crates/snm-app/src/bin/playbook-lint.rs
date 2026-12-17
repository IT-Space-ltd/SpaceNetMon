use snm_app::assistant::playbooks::embedded_playbooks;

fn main() {
    match embedded_playbooks() {
        Ok(cards) => {
            println!("playbook lint passed: {} cards", cards.len());
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}
