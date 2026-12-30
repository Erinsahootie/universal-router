//! AI-SPEC §8 `.COM` extension rule (Joel + Erin accepted): the
//! sniffer — not the router core — may emit `com`/`none`/16 iff no
//! known magic matched, the filename extension is `.com`
//! (case-insensitive), and the size is 1..=65280 bytes. Provenance
//! must read `extension`, never `magic`. Synthetic fixtures only.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use universal_router::{
    inspect_bytes, inspect_named, route_descriptor, Arch, Format, FormatSource, ReasonCode, Route,
    COM_MAX_SIZE,
};

fn named(name: &str, bytes: &[u8]) -> universal_router::Inspection {
    inspect_named(Some(name), bytes, bytes.len() as u64)
}

fn elf_x86_64() -> Vec<u8> {
    let mut b = vec![0u8; 64];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2; // EI_CLASS 64
    b[5] = 1; // EI_DATA little-endian
    b[18..20].copy_from_slice(&62u16.to_le_bytes()); // e_machine x86-64
    b
}

fn macho_arm64() -> Vec<u8> {
    let mut b = vec![0u8; 32];
    b[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    b[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
    b
}

#[test]
fn com_size_boundaries_route_dos_or_deny_unknown() {
    assert_eq!(COM_MAX_SIZE, 65_280);
    for size in [1usize, 65_280] {
        let bytes = vec![0x90u8; size]; // NOP sled, no magic
        let ins = named("game.com", &bytes);
        assert_eq!(ins.format, Format::Com, "size {size}");
        assert_eq!(ins.arch, Arch::None, "size {size}");
        assert_eq!(ins.format.spec_str(), "com", "size {size}");
        assert_eq!(ins.arch.spec_str(), "none", "size {size}");
        assert_eq!(ins.bits, 16, "size {size}");
        assert_eq!(ins.route, Route::Dos, "size {size}");
        assert_eq!(ins.reason_code, ReasonCode::DosBinary, "size {size}");
        assert_eq!(ins.format_source, FormatSource::Extension, "size {size}");
        assert!(ins.is_routable(), "size {size}");
        // The emitted descriptor is exactly what the pure router
        // routes to dos — sniffer and core agree, core unchanged.
        let d = route_descriptor(ins.format.spec_str(), ins.arch.spec_str(), ins.bits);
        assert_eq!(
            (d.route, d.reason_code),
            (Route::Dos, ReasonCode::DosBinary)
        );
    }
    for size in [0usize, 65_281] {
        let bytes = vec![0x90u8; size];
        let ins = named("game.com", &bytes);
        assert_eq!(ins.format, Format::Unknown, "size {size}");
        assert_eq!(ins.route, Route::Deny, "size {size}");
        assert_eq!(ins.reason_code, ReasonCode::UnknownFormat, "size {size}");
        assert_eq!(ins.format_source, FormatSource::None, "size {size}");
        assert!(!ins.is_routable(), "size {size}");
    }
}

#[test]
fn com_extension_case_and_shape() {
    let bytes = b"\xb8\x00\x4c\xcd\x21"; // mov ax,4c00h; int 21h
    for name in ["game.com", "GAME.COM", "Game.CoM", "/opt/dos/game.com"] {
        let ins = named(name, bytes);
        assert_eq!(
            (ins.format, ins.route, ins.format_source),
            (Format::Com, Route::Dos, FormatSource::Extension),
            "{name}"
        );
    }
    // No extension, wrong extension, double extension, a `.com`
    // directory component, and an extension-only basename all deny.
    for name in [
        "game",
        "game.exe",
        "game.com.exe",
        "game.com/save",
        ".com",
        "game.comm",
    ] {
        let ins = named(name, bytes);
        assert_eq!(
            (ins.format, ins.route, ins.reason_code),
            (Format::Unknown, Route::Deny, ReasonCode::UnknownFormat),
            "{name}"
        );
    }
    // No filename at all: the magic-only sniffer never emits com.
    let ins = inspect_bytes(bytes);
    assert_eq!((ins.format, ins.route), (Format::Unknown, Route::Deny));
    let ins = inspect_named(None, bytes, bytes.len() as u64);
    assert_eq!((ins.format, ins.route), (Format::Unknown, Route::Deny));
}

#[test]
fn known_magic_named_com_routes_by_magic_not_extension() {
    let ins = named("actually-elf.com", &elf_x86_64());
    assert_eq!(
        (ins.format, ins.route, ins.format_source),
        (Format::Elf64, Route::Native, FormatSource::Magic)
    );

    // DOS MZ named .com is mz-dos by magic, not com by extension.
    let mut mz = vec![0u8; 128];
    mz[0] = b'M';
    mz[1] = b'Z';
    mz[0x3c..0x40].copy_from_slice(&64u32.to_le_bytes());
    let ins = named("actually-mz.com", &mz);
    assert_eq!(
        (ins.format, ins.route, ins.format_source),
        (Format::DosMz, Route::Dos, FormatSource::Magic)
    );

    // Wrong-arch magic named .com stays vm-later, never dos.
    let ins = named("actually-macho.com", &macho_arm64());
    assert_eq!(
        (ins.route, ins.reason_code, ins.format_source),
        (Route::VmLater, ReasonCode::WrongArch, FormatSource::Magic)
    );
    assert!(!ins.is_routable());

    // Malformed known-magic header named .com denies; it is never
    // reinterpreted as a .COM image.
    let mut bad_elf = elf_x86_64();
    bad_elf[4] = 9; // bad EI_CLASS
    let ins = named("broken.com", &bad_elf);
    assert_eq!(
        (ins.format, ins.route, ins.format_source),
        (Format::Malformed, Route::Deny, FormatSource::Magic)
    );

    // A bare MZ prefix is known magic too, not a 2-byte .COM.
    let ins = named("tiny.com", b"MZ");
    assert_eq!((ins.format, ins.route), (Format::Unknown, Route::Deny));
}

#[test]
fn spoofed_text_com_routes_dos_with_extension_provenance() {
    // Documented risk of the accepted rule: the bytes prove
    // nothing, so renamed text routes dos — but the provenance
    // flag and reason say exactly that, for guardian/audit.
    let ins = named("notes.com", b"hello, definitely not code\n");
    assert_eq!((ins.format, ins.route), (Format::Com, Route::Dos));
    assert_eq!(ins.format_source, FormatSource::Extension);
    assert!(ins.reason.contains("extension"), "{}", ins.reason);
    assert!(ins.reason.contains("not verified"), "{}", ins.reason);
    let json = ins.to_json(Some("notes.com"));
    for needle in [
        "\"format\":\"com\"",
        "\"arch\":\"none\"",
        "\"spec_format\":\"com\"",
        "\"spec_arch\":\"none\"",
        "\"bits\":16",
        "\"format_source\":\"extension\"",
        "\"route\":\"dos\"",
        "\"reason_code\":\"dos-binary\"",
    ] {
        assert!(json.contains(needle), "{needle} missing from {json}");
    }
    // Magic-proved and unknown verdicts state their provenance too.
    let json = named("tool", &elf_x86_64()).to_json(None);
    assert!(json.contains("\"format_source\":\"magic\""), "{json}");
    let json = named("mystery", b"????????").to_json(None);
    assert!(json.contains("\"format_source\":\"none\""), "{json}");
}

// ---- CLI --------------------------------------------------------------------

fn temp_fixture(name: &str, bytes: &[u8]) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "universal-router-com-{}-{name}",
        std::process::id()
    ));
    fs::write(&path, bytes).unwrap();
    path
}

fn cli(args: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_universal-router"))
        .args(args)
        .output()
        .unwrap();
    (out.status.code(), String::from_utf8(out.stdout).unwrap())
}

#[test]
fn cli_inspect_com_json_and_size_refusals() {
    let game = temp_fixture("GAME.COM", b"\xb8\x00\x4c\xcd\x21");
    let (code, json) = cli(&["inspect", game.to_str().unwrap(), "--json"]);
    assert_eq!(code, Some(0), "{json}");
    assert!(json.contains("\"format\":\"com\""), "{json}");
    assert!(json.contains("\"format_source\":\"extension\""), "{json}");
    assert!(json.contains("\"route\":\"dos\""), "{json}");
    let _ = fs::remove_file(&game);

    for (name, bytes) in [
        ("empty.com", Vec::new()),
        ("huge.com", vec![0x90u8; 65_281]),
        ("mystery", b"not a binary at all.....".to_vec()),
    ] {
        let path = temp_fixture(name, &bytes);
        let (code, json) = cli(&["inspect", path.to_str().unwrap(), "--json"]);
        assert_eq!(code, Some(3), "{name}: {json}");
        assert!(json.contains("\"route\":\"deny\""), "{name}: {json}");
        assert!(
            json.contains("\"reason_code\":\"unknown-format\""),
            "{name}: {json}"
        );
        assert!(
            json.contains("\"format_source\":\"none\""),
            "{name}: {json}"
        );
        let _ = fs::remove_file(&path);
    }
}

#[test]
fn cli_desktop_entry_com_provenance_and_refusals() {
    // Extension-sourced .COM plans (placeholder launcher intact),
    // with the provenance in both the plan JSON and the entry.
    let game = temp_fixture("notes.com", b"hello, definitely not code\n");
    let (code, json) = cli(&["desktop-entry", game.to_str().unwrap(), "--json"]);
    assert_eq!(code, Some(0), "{json}");
    assert!(json.contains("\"planned\":true"), "{json}");
    assert!(json.contains("\"route\":\"dos\""), "{json}");
    assert!(json.contains("\"format_source\":\"extension\""), "{json}");
    assert!(
        json.contains("X-Universal-FormatSource=extension"),
        "{json}"
    );
    assert!(json.contains("\"writes_performed\":false"), "{json}");
    assert!(json.contains("\"launcher_name_decided\":false"), "{json}");
    let _ = fs::remove_file(&game);

    // Deny and vm-later still refuse, whatever the filename.
    for (name, bytes) in [
        ("mystery", b"not a binary at all.....".to_vec()),
        ("actually-macho.com", macho_arm64()),
    ] {
        let path = temp_fixture(name, &bytes);
        let (code, json) = cli(&["desktop-entry", path.to_str().unwrap(), "--json"]);
        assert_eq!(code, Some(3), "{name}: {json}");
        assert!(json.contains("\"planned\":false"), "{name}: {json}");
        assert!(json.contains("\"files\":[]"), "{name}: {json}");
        let _ = fs::remove_file(&path);
    }
}
