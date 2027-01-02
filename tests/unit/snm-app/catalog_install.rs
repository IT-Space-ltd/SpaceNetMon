use super::*;

fn hint(os: &str, folder: &str) -> CatalogLocationHintFact {
    CatalogLocationHintFact {
        os: os.into(),
        install_folder: folder.into(),
        source_type: "official-doc".into(),
        source_ref: "https://example.test".into(),
    }
}

#[test]
fn posix_folder_matching_is_boundary_aware_and_case_sensitive() {
    for path in [
        "/opt/example/app",
        "/opt/example/bin/app",
        "/opt//example/bin/app",
    ] {
        assert!(path_within_install_folder(path, "/opt/example", "linux"));
    }
    for path in [
        "/opt/example",
        "/opt/example-other/app",
        "/opt/Example/bin/app",
        "relative/example/app",
        "/opt/example/../example/bin/app",
    ] {
        assert!(!path_within_install_folder(path, "/opt/example", "linux"));
    }
}

#[test]
fn windows_folder_matching_is_boundary_aware_and_case_insensitive() {
    for path in [
        r"C:\Program Files\Example\example.exe",
        r"c:\program files\example\bin\example.exe",
        r"C:/Program Files/Example/example.exe",
    ] {
        assert!(path_within_install_folder(
            path,
            r"C:\Program Files\Example",
            "windows"
        ));
    }
    for path in [
        r"C:\Program Files\Example",
        r"C:\Program Files\ExampleOther\example.exe",
        r"Example\example.exe",
    ] {
        assert!(!path_within_install_folder(
            path,
            r"C:\Program Files\Example",
            "windows"
        ));
    }
}

#[test]
fn install_hint_expansion_uses_exact_system_and_reports_unresolved_rows() {
    let hints = [
        hint("linux", "/opt/example"),
        hint("linux", "~/example"),
        hint("windows", r"%programfiles%\example"),
        hint("macos", "/Applications/Example.app"),
    ];
    let linux = prepare_install_folder_hints(&hints, "linux", |_| None, Some("/home/testuser"));
    assert_eq!(linux.current_os_hint_count, 2);
    assert_eq!(linux.unresolved_hint_count, 0);
    assert_eq!(
        linux.folders,
        vec![
            "/home/testuser/example".to_string(),
            "/opt/example".to_string()
        ]
    );

    let windows = prepare_install_folder_hints(
        &hints,
        "windows",
        |name| (name == "ProgramFiles").then(|| r"C:\Program Files".to_string()),
        None,
    );
    assert_eq!(windows.current_os_hint_count, 1);
    assert_eq!(windows.unresolved_hint_count, 0);
    assert_eq!(
        windows.folders,
        vec![r"C:\Program Files\example".to_string()]
    );

    let root = prepare_install_folder_hints(
        &[hint("windows", r"%programfiles%\example")],
        "windows",
        |name| (name == "ProgramFiles").then(|| r"C:\".to_string()),
        None,
    );
    assert_eq!(root.folders, vec![r"C:\example".to_string()]);

    let unresolved = prepare_install_folder_hints(&hints, "windows", |_| None, None);
    assert_eq!(unresolved.current_os_hint_count, 1);
    assert_eq!(unresolved.unresolved_hint_count, 1);
    assert!(unresolved.folders.is_empty());

    let traversal_base = prepare_install_folder_hints(
        &[hint("windows", r"%programfiles%\example")],
        "windows",
        |name| (name == "ProgramFiles").then(|| r"C:\Program Files\..\Program Files".to_string()),
        None,
    );
    assert_eq!(traversal_base.unresolved_hint_count, 1);
    assert!(
        traversal_base.folders.is_empty(),
        "an expansion base with traversal cannot make the owner-approved hint concrete"
    );
}

#[test]
fn lexical_concreteness_accepts_absolute_paths_and_rejects_unproven_shapes() {
    assert!(path_is_lexically_concrete_for_os(
        "/opt/example/bin/app",
        "linux"
    ));
    assert!(!path_is_lexically_concrete_for_os(
        "/opt/example/../example/bin/app",
        "linux"
    ));
    assert!(!path_is_lexically_concrete_for_os(
        "relative/bin/app",
        "linux"
    ));
    assert!(path_is_lexically_concrete_for_os(
        r"C:\Program Files\Example\app.exe",
        "windows"
    ));
    assert!(!path_is_lexically_concrete_for_os(
        r"C:\Program Files\Example\..\Example\app.exe",
        "windows"
    ));
}

#[test]
fn parent_folder_preserves_observed_spelling() {
    assert_eq!(
        parent_folder_for_os("/opt/example/bin/app", "linux"),
        Some("/opt/example/bin".to_string())
    );
    assert_eq!(parent_folder_for_os("/app", "linux"), Some("/".to_string()));
    assert_eq!(
        parent_folder_for_os(r"C:\Apps\Example\app.exe", "windows"),
        Some(r"C:\Apps\Example".to_string())
    );
    assert_eq!(
        parent_folder_for_os("C:/Apps/Example/app.exe", "windows"),
        Some(r"C:\Apps\Example".to_string())
    );
    assert_eq!(parent_folder_for_os("app", "linux"), None);
}
