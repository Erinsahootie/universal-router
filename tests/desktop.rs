//! Dry-run desktop-entry planning: entry text, ownership split,
//! escaping, and refusals. Nothing here (or in the code under test)
//! writes a desktop file; CLI tests only read synthetic fixtures.

use std::fs;
use std::process::Command;

use universal_router::{
    escape_desktop_string, escape_exec_arg, mime_type_for_format, plan_desktop_entry,
    route_descriptor, DesktopEntryOutcome, Route, LAUNCHER_PLACEHOLDER, SHARED_HANDLER_FILE_NAME,
};

fn planned(path: &str, format: &str, arch: &str, bits: u8) -> universal_router::DesktopEntryPlan {
    let decision = route_descriptor(format, arch, bits);
    match plan_desktop_entry(path, &decision) {
        DesktopEntryOutcome::Planned(plan) => *plan,
        other => panic!("expected plan for {path} {format}/{arch}/{bits}, got {other:?}"),
    }
}

fn refused(path: &str, format: &str, arch: &str, bits: u8) -> String {
    let decision = route_descriptor(format, arch, bits);
    match plan_desktop_entry(path, &decision) {
        DesktopEntryOutcome::Refused { refusal, .. } => refusal,
        other => panic!("expected refusal for {path} {format}/{arch}/{bits}, got {other:?}"),
    }
}

#[test]
fn wine_plan_entry_and_single_owned_file() {
    let plan = planned("/home/user/Games/game.exe", "pe", "x86_64", 64);
    assert_eq!(plan.route, Route::Wine);
    assert!(plan.desktop_file_name.starts_with("universal-game-"));
    assert!(plan.desktop_file_name.ends_with(".desktop"));
    let entry = &plan.desktop_entry;
    assert!(
        entry.starts_with("[Desktop Entry]\nType=Application\n"),
        "{entry}"
    );
    assert!(entry.contains("Name=game\n"), "{entry}");
    // Placeholder launcher, clearly marked, assumed argv shape.
    assert!(LAUNCHER_PLACEHOLDER.contains("PLACEHOLDER"));
    assert!(
        entry.contains(&format!(
            "Exec={LAUNCHER_PLACEHOLDER} --route wine -- /home/user/Games/game.exe %f\n"
        )),
        "{entry}"
    );
    assert!(
        entry.contains("MimeType=application/x-ms-dos-executable;\n"),
        "{entry}"
    );
    assert!(entry.contains("X-Universal-Route=wine\n"), "{entry}");
    assert_eq!(plan.mime_type, "application/x-ms-dos-executable");
    // Ownership: exactly one planned file (the per-binary entry).
    // Shared handler/mimeapps files are the installer's, never here.
    assert_eq!(plan.files.len(), 1);
    assert_ne!(plan.desktop_file_name, SHARED_HANDLER_FILE_NAME);
    assert_eq!(
        plan.files[0].path,
        format!("~/.local/share/applications/{}", plan.desktop_file_name)
    );
    assert_eq!(plan.files[0].action, "would-write");
    assert_eq!(plan.files[0].contents, plan.desktop_entry);
}

#[test]
fn each_routable_route_plans_with_its_mime_type() {
    for (path, format, arch, bits, route, mime) in [
        (
            "/opt/tool",
            "elf",
            "x86_64",
            64,
            "native",
            "application/x-executable",
        ),
        (
            "/opt/tool32",
            "elf",
            "i386",
            32,
            "native",
            "application/x-executable",
        ),
        (
            "/opt/App",
            "macho",
            "x86_64",
            64,
            "darling",
            "application/x-mach-binary",
        ),
        (
            "/opt/old.exe",
            "mz-dos",
            "none",
            16,
            "dos",
            "application/x-ms-dos-executable",
        ),
        (
            "/opt/old.com",
            "com",
            "none",
            16,
            "dos",
            "application/x-ms-dos-executable",
        ),
    ] {
        let plan = planned(path, format, arch, bits);
        assert_eq!(plan.route.as_str(), route);
        assert!(
            plan.desktop_entry.contains(&format!("MimeType={mime};\n")),
            "{}",
            plan.desktop_entry
        );
        assert_eq!(plan.mime_type, mime);
        assert_eq!(mime_type_for_format(format), Some(mime));
        assert_eq!(plan.files.len(), 1);
    }
}

#[test]
fn deny_and_vm_later_produce_no_entry_and_say_why() {
    let r = refused("/opt/mystery", "unknown", "none", 0);
    assert!(r.contains("deny") && r.contains("unknown-format"), "{r}");
    let r = refused("/opt/arm-game.exe", "pe", "aarch64", 64);
    assert!(r.contains("vm-later") && r.contains("wrong-arch"), "{r}");
    let r = refused("/opt/bad", "elf", "x86_64", 32);
    assert!(r.contains("deny") && r.contains("unsupported-arch"), "{r}");
    // Refusal JSON: no files, dry-run marked.
    let decision = route_descriptor("unknown", "none", 0);
    let json = plan_desktop_entry("/opt/mystery", &decision).to_json();
    assert!(json.contains("\"planned\":false"), "{json}");
    assert!(json.contains("\"files\":[]"), "{json}");
    assert!(json.contains("\"dry_run\":true"), "{json}");
    assert!(json.contains("\"writes_performed\":false"), "{json}");
}

#[test]
fn forged_or_stale_routable_decision_refuses() {
    // Hand-built decision the §4 router would never give.
    let mut decision = route_descriptor("pe", "aarch64", 64);
    decision.route = Route::Wine;
    match plan_desktop_entry("/opt/game.exe", &decision) {
        DesktopEntryOutcome::Refused { refusal, .. } => {
            assert!(refusal.contains("does not reproduce"), "{refusal}")
        }
        other => panic!("expected refusal, got {other:?}"),
    }
}

#[test]
fn unusable_paths_refuse() {
    for path in [
        "",
        "relative/game.exe",
        "/opt/dir/",
        "/opt/bad\nname.exe",
        "/",
    ] {
        let r = refused(path, "pe", "x86_64", 64);
        assert!(r.contains("absolute"), "{path:?}: {r}");
    }
}

#[test]
fn exec_escaping_spaces_percent_quotes_and_friends() {
    // Plain path: untouched. Literal % doubles even unquoted.
    assert_eq!(escape_exec_arg("/opt/game.exe"), "/opt/game.exe");
    assert_eq!(escape_exec_arg("/opt/100%.exe"), "/opt/100%%.exe");
    // Spaces force double quotes; % still doubles inside them.
    assert_eq!(
        escape_exec_arg("/opt/My Games/100% Fun.exe"),
        "\"/opt/My Games/100%% Fun.exe\""
    );
    // Quote, dollar, backtick, backslash escape inside the quotes.
    assert_eq!(
        escape_exec_arg("/opt/a \"b\" $c `d` e\\f.exe"),
        "\"/opt/a \\\"b\\\" \\$c \\`d\\` e\\\\f.exe\""
    );
    // Single quote / semicolon force quoting but need no escape inside.
    assert_eq!(escape_exec_arg("/opt/it's;rm.exe"), "\"/opt/it's;rm.exe\"");
    assert_eq!(escape_exec_arg(""), "\"\"");

    // End to end: the Exec line carries the escaped path exactly once.
    let plan = planned("/opt/My Games/100% \"Fun\".exe", "pe", "i386", 32);
    assert!(
        plan.desktop_entry.contains(&format!(
            "Exec={LAUNCHER_PLACEHOLDER} --route wine -- \"/opt/My Games/100%% \\\"Fun\\\".exe\" %f\n"
        )),
        "{}",
        plan.desktop_entry
    );
}

#[test]
fn string_escaping_name_percent_is_literal() {
    assert_eq!(escape_desktop_string("a\\b"), "a\\\\b");
    assert_eq!(escape_desktop_string("a\nb\tc\rd"), "a\\nb\\tc\\rd");
    // % is not a field code outside Exec: Name keeps it single.
    let plan = planned("/opt/100% Fun.exe", "pe", "x86_64", 64);
    assert!(
        plan.desktop_entry.contains("Name=100% Fun\n"),
        "{}",
        plan.desktop_entry
    );
    assert!(
        plan.desktop_entry.contains("100%%"),
        "{}",
        plan.desktop_entry
    );
}

#[test]
fn display_name_and_file_name_rules() {
    // Extension stripped for display only; slug + path hash in file name.
    let a = planned("/a/My Game!.exe", "pe", "x86_64", 64);
    let b = planned("/b/My Game!.exe", "pe", "x86_64", 64);
    assert!(
        a.desktop_entry.contains("Name=My Game!\n"),
        "{}",
        a.desktop_entry
    );
    assert!(
        a.desktop_file_name.starts_with("universal-my-game-"),
        "{}",
        a.desktop_file_name
    );
    // Same basename, different directories: no collision.
    assert_ne!(a.desktop_file_name, b.desktop_file_name);
    // Deterministic: same path, same plan.
    assert_eq!(a, planned("/a/My Game!.exe", "pe", "x86_64", 64));
    // Dotfile / extension-only basename falls back, never empty Name.
    let plan = planned("/opt/.exe", "pe", "x86_64", 64);
    assert!(
        plan.desktop_entry.contains("Name=Universal app\n"),
        "{}",
        plan.desktop_entry
    );
}

#[test]
fn plan_json_is_dry_run_and_flags_placeholder() {
    let decision = route_descriptor("macho", "x86_64", 64);
    let json = plan_desktop_entry("/opt/App", &decision).to_json();
    for needle in [
        "\"dry_run\":true",
        "\"writes_performed\":false",
        "\"planned\":true",
        "\"launcher_name_decided\":false",
        "\"xdg_env_resolved\":false",
        "\"route\":\"darling\"",
        "~/.local/share/applications/universal-app-",
        "\"installable_as_is\":false",
        "\"mime_type\":\"application/x-mach-binary\"",
    ] {
        assert!(json.contains(needle), "{needle} missing from {json}");
    }
    assert!(json.contains(LAUNCHER_PLACEHOLDER), "{json}");
}

// ---- CLI (synthetic fixtures only, like tests/conformance.rs) ----

fn temp_fixture(name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "universal-router-desktop-{name}-{}",
        std::process::id()
    ));
    fs::write(&path, bytes).unwrap();
    path
}

fn pe_x86_64() -> Vec<u8> {
    let mut b = vec![0u8; 0x100];
    b[0] = b'M';
    b[1] = b'Z';
    b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    b[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    b[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
    b
}

#[test]
fn cli_desktop_entry_plans_routable_and_refuses_unknown() {
    let exe = temp_fixture("game.exe", &pe_x86_64());
    let out = Command::new(env!("CARGO_BIN_EXE_universal-router"))
        .args(["desktop-entry", exe.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let json = String::from_utf8(out.stdout).unwrap();
    assert!(json.contains("\"planned\":true"), "{json}");
    assert!(json.contains("\"route\":\"wine\""), "{json}");
    assert!(json.contains("\"writes_performed\":false"), "{json}");
    let _ = fs::remove_file(&exe);

    // Extensionless unknown still refuses. (Unknown bytes named
    // *.com now plan as extension-sourced dos — §8; see
    // tests/com_extension.rs.)
    let mystery = temp_fixture("mystery", b"not a binary at all.....");
    let out = Command::new(env!("CARGO_BIN_EXE_universal-router"))
        .args(["desktop-entry", mystery.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let json = String::from_utf8(out.stdout).unwrap();
    assert!(json.contains("\"planned\":false"), "{json}");
    assert!(json.contains("unknown-format"), "{json}");
    let _ = fs::remove_file(&mystery);
}

#[test]
fn cli_desktop_entry_absolutises_relative_path() {
    let dir = std::env::temp_dir().join(format!(
        "universal-router-desktop-rel-{}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("game.exe"), pe_x86_64()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_universal-router"))
        .args(["desktop-entry", "game.exe", "--json"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let json = String::from_utf8(out.stdout).unwrap();
    assert!(json.contains("\"planned\":true"), "{json}");
    assert!(
        json.contains(&format!("{}/game.exe", dir.display())),
        "{json}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn router_never_plans_shared_or_mimeapps_files() {
    // Ownership regression: no format's plan touches the shared
    // handler, mime XML, or mimeapps.list (all installer's), and
    // the canonical placeholder spelling is exact.
    assert_eq!(
        LAUNCHER_PLACEHOLDER,
        "universal-launcher-PLACEHOLDER-UNDECIDED"
    );
    assert_eq!(SHARED_HANDLER_FILE_NAME, "universal.desktop");
    for (path, format, arch, bits) in [
        ("/opt/tool", "elf", "x86_64", 64),
        ("/opt/game.exe", "pe", "x86_64", 64),
        ("/opt/App", "macho", "x86_64", 64),
        ("/opt/old.com", "com", "none", 16),
    ] {
        let plan = planned(path, format, arch, bits);
        assert_eq!(plan.files.len(), 1);
        assert!(
            !plan.files[0].path.contains("mimeapps"),
            "{}",
            plan.files[0].path
        );
        assert!(!plan.files[0].path.ends_with(SHARED_HANDLER_FILE_NAME));
        assert!(!plan.desktop_entry.contains("[Default Applications]"));
    }
    assert_eq!(mime_type_for_format("unknown"), None);
}
