//! Cross-repo conformance vectors (round 4, lane B).
//!
//! Sources, read-only for this lane:
//! - `universal-specs/AI-SPEC.md` §4 (routing), §5 (guardian engines),
//!   §6 (launch plans) and `universal-specs/vectors/route/*.json`.
//! - `guardian` engine vocabulary (`mach-o`, `mz`, `amd64`, `arm64`,
//!   `i8086`) as aliases the router normalises to spec names.
//!
//! The router side of the contract is pinned here. Where guardian
//! currently disagrees with the spec, that is called out in comments
//! and in the lane report; this crate does not edit guardian.
//! Synthetic headers only — no real binaries.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use universal_router::{inspect_bytes, route_descriptor, ReasonCode, Route};

/// One §4 descriptor vector: (format, arch, bits, route, reason).
type Vector = (&'static str, &'static str, u8, Route, &'static str);

fn check(vectors: &[Vector]) {
    for &(format, arch, bits, route, reason) in vectors {
        let d = route_descriptor(format, arch, bits);
        assert_eq!(
            (d.route, d.reason_code.as_str()),
            (route, reason),
            "{format}/{arch}/{bits}"
        );
        // Routable is exactly the four current engines; vm-later and
        // deny are refusals now, never an approval.
        assert_eq!(
            d.route.is_routable(),
            matches!(
                route,
                Route::Native | Route::Wine | Route::Darling | Route::Dos
            ),
            "{format}/{arch}/{bits} routable"
        );
        assert!(
            matches!(
                d.route.as_str(),
                "native" | "wine" | "darling" | "dos" | "vm-later" | "deny"
            ),
            "{format}/{arch}/{bits} route vocabulary"
        );
    }
}

#[test]
fn spec_route_vectors_cover_all_six_routes() {
    // The seven shipped universal-specs vectors/route/*.json first,
    // then the §4 rules those files do not yet cover (elf/macho i386,
    // macho aarch64, com, arm/other wrong-arch, inconsistent none).
    // Adding vectors to universal-specs is the specs lane's call;
    // these mirror the normative rules so drift fails here.
    check(&[
        // Shipped spec vectors, verbatim.
        ("elf", "x86_64", 64, Route::Native, "native-elf"),
        ("macho", "x86_64", 64, Route::Darling, "macos-macho"),
        ("mz-dos", "none", 16, Route::Dos, "dos-binary"),
        ("pe", "i386", 32, Route::Wine, "windows-pe"),
        ("pe", "aarch64", 64, Route::VmLater, "wrong-arch"),
        ("pe", "x86_64", 64, Route::Wine, "windows-pe"),
        ("unknown", "none", 0, Route::Deny, "unknown-format"),
        // §4 rule 1/3: i386 is native/darling, not amd64-only.
        ("elf", "i386", 32, Route::Native, "native-elf"),
        ("macho", "i386", 32, Route::Darling, "macos-macho"),
        // §4 rule 4: com is a descriptor format (caller-asserted;
        // never inferred from a filename — see extension test below).
        ("com", "none", 16, Route::Dos, "dos-binary"),
        // §4 rule 5: known format, non-x86 arch -> vm-later/wrong-arch.
        ("elf", "aarch64", 64, Route::VmLater, "wrong-arch"),
        ("elf", "arm", 32, Route::VmLater, "wrong-arch"),
        ("elf", "other", 64, Route::VmLater, "wrong-arch"),
        ("pe", "arm", 32, Route::VmLater, "wrong-arch"),
        ("pe", "other", 32, Route::VmLater, "wrong-arch"),
        ("macho", "aarch64", 64, Route::VmLater, "wrong-arch"),
        ("macho", "arm", 32, Route::VmLater, "wrong-arch"),
        ("macho", "other", 64, Route::VmLater, "wrong-arch"),
        // §4 rule 7: inconsistent descriptor -> deny/unsupported-arch.
        ("elf", "none", 0, Route::Deny, "unsupported-arch"),
        ("pe", "none", 0, Route::Deny, "unsupported-arch"),
        ("macho", "none", 0, Route::Deny, "unsupported-arch"),
        ("mz-dos", "x86_64", 64, Route::Deny, "unsupported-arch"),
        ("mz-dos", "aarch64", 64, Route::Deny, "unsupported-arch"),
        ("com", "x86_64", 64, Route::Deny, "unsupported-arch"),
        ("com", "aarch64", 64, Route::Deny, "unsupported-arch"),
        // §4 rule 6: unknown never guesses, whatever arch is claimed.
        ("unknown", "x86_64", 64, Route::Deny, "unknown-format"),
        ("unknown", "i386", 32, Route::Deny, "unknown-format"),
    ]);
}

#[test]
fn guardian_alias_vocabulary_aligns_with_spec_routes() {
    // Guardian spellings must land on the same route the spec names
    // do, so a router decision can be handed to guardian unchanged
    // in meaning. NOTE (cross-repo gap, guardian lane): guardian
    // currently denies native/elf/i386 and darling/mach-o/i386 even
    // though §4 routes both; the router verdicts below are the spec
    // side of that alignment and must not be weakened to match.
    check(&[
        ("elf", "amd64", 64, Route::Native, "native-elf"),
        ("elf", "i386", 32, Route::Native, "native-elf"),
        ("pe", "amd64", 64, Route::Wine, "windows-pe"),
        ("pe", "i386", 32, Route::Wine, "windows-pe"),
        ("mach-o", "amd64", 64, Route::Darling, "macos-macho"),
        ("mach-o", "x86_64", 64, Route::Darling, "macos-macho"),
        ("mach-o", "i386", 32, Route::Darling, "macos-macho"),
        ("mach-o", "arm64", 64, Route::VmLater, "wrong-arch"),
        ("mz", "i8086", 16, Route::Dos, "dos-binary"),
        ("mz", "i386", 16, Route::Dos, "dos-binary"),
        ("com", "i8086", 16, Route::Dos, "dos-binary"),
        ("com", "i386", 16, Route::Dos, "dos-binary"),
    ]);
    // Aliases normalise to canonical spec names on the way out.
    let d = route_descriptor("mach-o", "arm64", 64);
    assert_eq!((d.format, d.arch), ("macho", "aarch64"));
    assert!(!d.route.is_routable());
    let d = route_descriptor("mz", "i8086", 16);
    assert_eq!((d.format, d.arch), ("mz-dos", "none"));
}

#[test]
fn qemu_and_wasm_are_never_routed_or_approvable() {
    // AI-SPEC §§4-6: qemu/wasm are documented later engines only.
    // No descriptor naming them — as format or arch — may produce a
    // routable (hence guardian-approvable / plannable) decision.
    // NOTE (cross-repo gap, guardian lane): guardian currently
    // allows/warns some qemu/wasm requests; §5 says a request naming
    // them is not approvable yet. Router side: always deny.
    for format in ["qemu", "wasm"] {
        for arch in [
            "x86_64", "amd64", "i386", "aarch64", "arm64", "arm", "wasm32", "wasm64", "none",
        ] {
            let d = route_descriptor(format, arch, 64);
            assert_eq!(d.route, Route::Deny, "{format}/{arch}");
            assert_eq!(d.reason_code, ReasonCode::UnknownFormat);
            assert!(!d.route.is_routable(), "{format}/{arch}");
        }
    }
    for format in ["elf", "pe", "macho", "mz-dos", "com", "unknown"] {
        for arch in ["qemu", "wasm", "wasm32", "wasm64", "riscv64"] {
            let d = route_descriptor(format, arch, 64);
            assert_eq!(d.route, Route::Deny, "{format}/{arch}");
            assert!(!d.route.is_routable(), "{format}/{arch}");
        }
    }
    // Exhaustive spec-vocabulary sweep: the route set is exactly the
    // six §4 names, and routable is exactly the four current engines.
    for format in ["elf", "pe", "macho", "mz-dos", "com", "unknown"] {
        for arch in ["x86_64", "i386", "aarch64", "arm", "other", "none"] {
            let d = route_descriptor(format, arch, 64);
            assert_ne!(d.route.as_str(), "qemu", "{format}/{arch}");
            assert_ne!(d.route.as_str(), "wasm", "{format}/{arch}");
            if d.route.is_routable() {
                assert!(
                    matches!(
                        d.route,
                        Route::Native | Route::Wine | Route::Darling | Route::Dos
                    ),
                    "{format}/{arch}"
                );
            }
        }
    }
    // A real Wasm module header is unknown-format today, not a route.
    let ins = inspect_bytes(b"\0asm\x01\0\0\0");
    assert_eq!(ins.route, Route::Deny);
    assert_eq!(ins.reason_code, ReasonCode::UnknownFormat);
    assert!(!ins.is_routable());
}

// ---- byte-level alignment with the descriptor vectors -----------------------

fn elf(machine: u16, class: u8) -> Vec<u8> {
    let mut b = vec![0u8; 64];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = class;
    b[5] = 1;
    b[6] = 1;
    b[18..20].copy_from_slice(&machine.to_le_bytes());
    b
}

fn pe(machine: u16, opt_magic: u16) -> Vec<u8> {
    let mut b = vec![0u8; 0x80 + 24 + 240];
    b[0] = b'M';
    b[1] = b'Z';
    b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    b[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
    b[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    b[0x98..0x9a].copy_from_slice(&opt_magic.to_le_bytes());
    b
}

fn macho(is64: bool, cputype: u32) -> Vec<u8> {
    let mut b = vec![0u8; 32];
    b[0..4].copy_from_slice(if is64 {
        &[0xcf, 0xfa, 0xed, 0xfe]
    } else {
        &[0xce, 0xfa, 0xed, 0xfe]
    });
    b[4..8].copy_from_slice(&cputype.to_le_bytes());
    b
}

#[test]
fn sniffed_headers_match_descriptor_vectors() {
    // Same verdict from bytes and from the equivalent descriptor, so
    // sniffer and pure router cannot drift: (bytes, spec format,
    // spec arch, route, reason).
    let cases: [(Vec<u8>, &str, &str, Route, ReasonCode); 8] = [
        (
            elf(62, 2),
            "elf",
            "x86_64",
            Route::Native,
            ReasonCode::NativeElf,
        ),
        (
            elf(3, 1),
            "elf",
            "i386",
            Route::Native,
            ReasonCode::NativeElf,
        ),
        (
            pe(0x8664, 0x20b),
            "pe",
            "x86_64",
            Route::Wine,
            ReasonCode::WindowsPe,
        ),
        // i386 PE -> wine via WoW64 (settled §4), at both layers.
        (
            pe(0x014c, 0x10b),
            "pe",
            "i386",
            Route::Wine,
            ReasonCode::WindowsPe,
        ),
        (
            macho(true, 0x0100_0007),
            "macho",
            "x86_64",
            Route::Darling,
            ReasonCode::MacosMacho,
        ),
        // Mach-O i386 -> darling; Mach-O arm64 -> vm-later, denied now.
        (
            macho(false, 7),
            "macho",
            "i386",
            Route::Darling,
            ReasonCode::MacosMacho,
        ),
        (
            macho(true, 0x0100_000c),
            "macho",
            "aarch64",
            Route::VmLater,
            ReasonCode::WrongArch,
        ),
        (
            pe(0xaa64, 0x20b),
            "pe",
            "aarch64",
            Route::VmLater,
            ReasonCode::WrongArch,
        ),
    ];
    for (bytes, format, arch, route, reason) in cases {
        let ins = inspect_bytes(&bytes);
        assert_eq!(
            (ins.route, ins.reason_code),
            (route, reason),
            "{format}/{arch}"
        );
        assert_eq!(ins.format.spec_str(), format);
        assert_eq!(ins.arch.spec_str(), arch);
        let d = route_descriptor(format, arch, ins.bits);
        assert_eq!((d.route, d.reason_code), (route, reason), "{format}/{arch}");
        assert_eq!(ins.is_routable(), d.route.is_routable());
    }
}

// ---- extension is never consulted (proposal only, not implemented) ----------

fn temp_fixture(name: &str, bytes: &[u8]) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "universal-router-conformance-{}-{name}",
        std::process::id()
    ));
    fs::write(&path, bytes).unwrap();
    path
}

fn cli_route(name: &str, bytes: &[u8]) -> (Option<i32>, String) {
    let path = temp_fixture(name, bytes);
    let out = Command::new(env!("CARGO_BIN_EXE_universal-router"))
        .args(["inspect", path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    let _ = fs::remove_file(&path);
    (out.status.code(), String::from_utf8(out.stdout).unwrap())
}

#[test]
fn filename_extension_never_routes() {
    // AI-SPEC §4: "The router never consults file extension." A .COM
    // has no magic, so unknown bytes named *.com still deny today;
    // extension-based .COM routing is a proposal only
    // (docs/com-extension-proposal.md), not implemented here.
    let (code, json) = cli_route("mystery.com", b"\xb8\x00\x4c\xcd\x21");
    assert_eq!(code, Some(3), "{json}");
    assert!(json.contains("\"route\":\"deny\""), "{json}");
    assert!(
        json.contains("\"reason_code\":\"unknown-format\""),
        "{json}"
    );

    // Magic wins over a misleading extension, in both directions.
    let (code, json) = cli_route("actually-elf.com", &elf(62, 2));
    assert_eq!(code, Some(0), "{json}");
    assert!(json.contains("\"route\":\"native\""), "{json}");

    let (code, json) = cli_route("actually-pe-i386.com", &pe(0x014c, 0x10b));
    assert_eq!(code, Some(0), "{json}");
    assert!(json.contains("\"route\":\"wine\""), "{json}");

    let (code, json) = cli_route("actually-macho-arm64.exe", &macho(true, 0x0100_000c));
    assert_eq!(code, Some(3), "{json}");
    assert!(json.contains("\"route\":\"vm-later\""), "{json}");

    let (code, json) = cli_route("mystery.exe", b"not a binary at all.....");
    assert_eq!(code, Some(3), "{json}");
    assert!(json.contains("\"route\":\"deny\""), "{json}");
}
