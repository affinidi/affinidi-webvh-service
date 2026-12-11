use super::*;

static LIST: &[RetiredSetting] = &[
    RetiredSetting {
        path: "control_url",
        applies: Applies::AnyValue,
        retired_in: "2026-09-28 (#225)",
        reason: "the edge has no REST link to its control plane",
        guidance: "Remove the line.",
        disposition: Disposition::Ignore,
        value_is_secret: false,
    },
    RetiredSetting {
        path: "trust_tasks.enforce_proofs",
        applies: Applies::Bool(true),
        retired_in: "2026-09-25 (#213)",
        reason: "proofs are always enforced",
        guidance: "Remove the line.",
        disposition: Disposition::Ignore,
        value_is_secret: false,
    },
    RetiredSetting {
        path: "trust_tasks.enforce_proofs",
        applies: Applies::AnyValue,
        retired_in: "2026-09-25 (#213)",
        reason: "proofs are always enforced",
        guidance: "Proofs can no longer be turned off. Remove the line.",
        disposition: Disposition::Refuse,
        value_is_secret: false,
    },
    RetiredSetting {
        path: "watchers",
        applies: Applies::AnyValue,
        retired_in: "2026-09-28 (#225)",
        reason: "watchers are fed by the control plane",
        guidance: "Map watchers in the control plane's [[registry.watchers]].",
        disposition: Disposition::Ignore,
        value_is_secret: true,
    },
    RetiredSetting {
        path: "watcher_sync",
        applies: Applies::AnyValue,
        retired_in: "2026-09-28 (#232)",
        reason: "the embedded watcher serves resolution only",
        guidance: "Remove the section.",
        disposition: Disposition::Ignore,
        value_is_secret: false,
    },
];
static REG: Registry = &[LIST];

const STAMP: Stamp<'static> = Stamp {
    date: "2026-12-10",
    service: "did-hosting-test",
    version: "1.2.3",
};

fn ignored(text: &str) -> Vec<&'static RetiredSetting> {
    find(&text.parse().unwrap(), REG)
        .into_iter()
        .filter(|s| s.disposition == Disposition::Ignore)
        .collect()
}

#[test]
fn a_key_is_commented_with_a_dated_stamp_and_the_rest_is_kept_byte_for_byte() {
    let text = "# my config\npublic_url = \"https://x.example\"   # keep\ncontrol_url = \"https://c.example\"\n\n[log]\nlevel = \"info\"\n";
    let r = comment_out(text, &ignored(text), &STAMP).unwrap();
    assert!(r.manual.is_empty());
    assert_eq!(
        r.text.unwrap(),
        "# my config\npublic_url = \"https://x.example\"   # keep\n\
         # 2026-12-10 retired (did-hosting-test 1.2.3): the edge has no REST link to its control plane\n\
         # control_url = \"https://c.example\"\n\n[log]\nlevel = \"info\"\n"
    );
    assert_eq!(r.edits[0].line, 3);
}

#[test]
fn crlf_and_a_missing_final_newline_are_kept() {
    let text = "a = 1\r\ncontrol_url = \"x\"";
    let r = comment_out(text, &ignored(text), &STAMP).unwrap();
    let out = r.text.unwrap();
    assert!(out.starts_with("a = 1\r\n# 2026-12-10 retired"), "{out:?}");
    assert!(out.ends_with("\r\n# control_url = \"x\""), "{out:?}");
}

#[test]
fn indentation_of_a_key_is_kept() {
    let text = "[trust_tasks]\n  enforce_proofs = true\n";
    let out = comment_out(text, &ignored(text), &STAMP)
        .unwrap()
        .text
        .unwrap();
    assert!(out.contains("\n  # 2026-12-10 retired"), "{out}");
    assert!(out.contains("\n  # enforce_proofs = true\n"), "{out}");
    let parsed: toml::Table = out.parse().unwrap();
    assert!(parsed["trust_tasks"].as_table().unwrap().is_empty());
}

#[test]
fn an_array_of_tables_is_commented_whole_without_its_secret_values() {
    let text = "server_did = \"did:x\"\n\n[[watchers]]\nurl = \"https://w1\"\ntoken = \"s3cret-1\"\n\n[[watchers]]\nurl = \"https://w2\"\ntoken = \"s3cret-2\"\n\n[log]\nlevel = \"debug\"\n";
    let r = comment_out(text, &ignored(text), &STAMP).unwrap();
    let out = r.text.unwrap();
    assert!(!out.contains("s3cret"), "{out}");
    assert!(
        out.contains("# [[watchers]]\n# url = <value removed>\n# token = <value removed>"),
        "{out}"
    );
    assert_eq!(out.matches("retired (did-hosting-test").count(), 2, "{out}");
    let parsed: toml::Table = out.parse().unwrap();
    assert!(parsed.get("watchers").is_none());
    assert_eq!(parsed["log"]["level"].as_str(), Some("debug"));
    assert_eq!(r.edits.len(), 1);
}

#[test]
fn a_table_with_a_multi_line_value_is_commented_whole() {
    let text = "[watcher_sync]\nsources = [\n  \"a\",\n  \"b\",\n]\ninterval = 5\n[log]\nlevel = \"info\"\n";
    let out = comment_out(text, &ignored(text), &STAMP)
        .unwrap()
        .text
        .unwrap();
    assert!(
        out.contains(
            "# [watcher_sync]\n# sources = [\n#   \"a\",\n#   \"b\",\n# ]\n# interval = 5\n[log]"
        ),
        "{out}"
    );
}

#[test]
fn a_dotted_key_spelling_the_path_is_found() {
    let text = "trust_tasks.enforce_proofs = true\n";
    let out = comment_out(text, &ignored(text), &STAMP)
        .unwrap()
        .text
        .unwrap();
    assert!(
        out.ends_with("# trust_tasks.enforce_proofs = true\n"),
        "{out}"
    );
}

#[test]
fn an_inline_table_is_left_for_a_person() {
    let text = "trust_tasks = { enforce_proofs = true }\n";
    let r = comment_out(text, &ignored(text), &STAMP).unwrap();
    assert!(r.text.is_none());
    assert_eq!(r.manual[0].why, "it is set inside an inline table");
    assert_eq!(r.manual[0].line, Some(1));
}

#[test]
fn refuse_entries_fail_the_load_and_are_never_edited() {
    let text = "[trust_tasks]\nenforce_proofs = false\n";
    let found = find(&text.parse().unwrap(), REG);
    assert_eq!(found[0].disposition, Disposition::Refuse);
    let r = comment_out(text, &found, &STAMP).unwrap();
    assert!(r.text.is_none() && r.edits.is_empty());
    let err = tolerate(text, REG, Path::new("c.toml"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("[trust_tasks] enforce_proofs"), "{err}");
    assert!(err.contains("can no longer be turned off"), "{err}");
}

#[test]
fn tolerate_drops_ignored_settings_and_passes_everything_else_through() {
    let clean = "[log]\nlevel = \"info\"\n";
    assert!(matches!(
        tolerate(clean, REG, Path::new("c")).unwrap(),
        Cow::Borrowed(_)
    ));
    let old = "control_url = \"x\"\n[log]\nlevel = \"info\"\n";
    let t = tolerate(old, REG, Path::new("c")).unwrap();
    let parsed: toml::Table = t.parse().unwrap();
    assert!(parsed.get("control_url").is_none());
    assert_eq!(parsed["log"]["level"].as_str(), Some("info"));
    // An inline table falls back to the parsed table, still without the key.
    let inline = "trust_tasks = { enforce_proofs = true }\n";
    let parsed: toml::Table = tolerate(inline, REG, Path::new("c"))
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        parsed["trust_tasks"]
            .as_table()
            .unwrap()
            .get("enforce_proofs")
            .is_none()
    );
    // Not TOML at all: left for the typed parser to report.
    assert!(matches!(
        tolerate("= =", REG, Path::new("c")).unwrap(),
        Cow::Borrowed(_)
    ));
}

#[test]
fn display_names_only_the_key_and_a_boolean() {
    assert_eq!(LIST[1].display(), "[trust_tasks] enforce_proofs = true");
    assert_eq!(LIST[3].display(), "watchers");
}

#[cfg(unix)]
#[test]
fn migrate_writes_atomically_keeps_mode_and_a_dated_backup() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let text = "control_url = \"x\"\n[log]\nlevel = \"info\"\n";
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();

    let dry = migrate_file(&path, REG, &STAMP, true).unwrap();
    assert_eq!(dry.commented.len(), 1);
    assert!(dry.written.is_none());
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        text,
        "dry run writes nothing"
    );

    let m = migrate_file(&path, REG, &STAMP, false).unwrap();
    let w = m.written.unwrap();
    let new = std::fs::read_to_string(&path).unwrap();
    assert!(new.contains("# control_url = \"x\""));
    let backup = w.backup.unwrap();
    assert!(backup.ends_with("config.toml.bak-2026-12-10"));
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), text);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o640
    );
    // Idempotent: nothing left to do.
    let again = migrate_file(&path, REG, &STAMP, false).unwrap();
    assert!(again.commented.is_empty() && again.written.is_none());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), new);
}

#[cfg(unix)]
#[test]
fn a_secret_edit_keeps_no_backup() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, "[[watchers]]\nurl = \"u\"\ntoken = \"t0ken\"\n").unwrap();
    let m = migrate_file(&path, REG, &STAMP, false).unwrap();
    assert!(m.written.unwrap().backup.is_none());
    let entries: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
    assert_eq!(entries.len(), 1, "no backup, no temp file left");
    assert!(!std::fs::read_to_string(&path).unwrap().contains("t0ken"));
}

#[cfg(unix)]
#[test]
fn a_read_only_file_is_left_alone_and_reported_per_line() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let text = "a = 1\ncontrol_url = \"x\"\n";
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
    // Root ignores the mode; nothing to check there.
    if std::fs::OpenOptions::new().write(true).open(&path).is_ok() {
        return;
    }
    let m = migrate_file(&path, REG, &STAMP, false).unwrap();
    assert!(m.written.is_none());
    assert_eq!(m.left.len(), 1);
    assert_eq!(m.left[0].1, Some(2));
    assert!(m.left[0].2.contains("not writable"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
}
