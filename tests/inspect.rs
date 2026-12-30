//! Synthetic header fixtures only — no real binaries anywhere.
//! Each builder emits the minimum bytes the parser is allowed to read.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use universal_router::{inspect_bytes, route_descriptor, Arch, Format, ReasonCode, Route};

// ---- fixture builders -------------------------------------------------------

fn elf(class: u8, big_endian: bool, machine: u16) -> Vec<u8> {
    let mut b = vec![0u8; 64];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = class; // EI_CLASS: 1 = 32-bit, 2 = 64-bit
    b[5] = if big_endian { 2 } else { 1 }; // EI_DATA
    b[6] = 1; // EI_VERSION
    let m = if big_endian {
        machine.to_be_bytes()
    } else {
        machine.to_le_bytes()
    };
    b[18..20].copy_from_slice(&m); // e_machine
    b
}

fn pe(machine: u16, opt_magic: u16) -> Vec<u8> {
    let pe_off = 0x80usize;
    let mut b = vec![0u8; pe_off + 24 + 240];
    b[0] = b'M';
    b[1] = b'Z';
    b[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes()); // e_lfanew
    b[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    b[pe_off + 4..pe_off + 6].copy_from_slice(&machine.to_le_bytes());
    b[pe_off + 20..pe_off + 22].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
    b[pe_off + 24..pe_off + 26].copy_from_slice(&opt_magic.to_le_bytes());
    b
}

fn dos_mz() -> Vec<u8> {
    let mut b = vec![0u8; 128];
    b[0] = b'M';
    b[1] = b'Z';
    // e_lfanew points inside the file but not at a PE signature.
    b[0x3c..0x40].copy_from_slice(&64u32.to_le_bytes());
    b
}

fn macho_thin(is64: bool, big_endian: bool, cputype: u32) -> Vec<u8> {
    let mut b = vec![0u8; 32];
    let magic: [u8; 4] = match (is64, big_endian) {
        (true, false) => [0xcf, 0xfa, 0xed, 0xfe],
        (true, true) => [0xfe, 0xed, 0xfa, 0xcf],
        (false, false) => [0xce, 0xfa, 0xed, 0xfe],
        (false, true) => [0xfe, 0xed, 0xfa, 0xce],
    };
    b[0..4].copy_from_slice(&magic);
    let c = if big_endian {
        cputype.to_be_bytes()
    } else {
        cputype.to_le_bytes()
    };
    b[4..8].copy_from_slice(&c);
    b
}

/// Fat Mach-O, big-endian header (the classic on-disk form).
/// `slices` = (cputype, offset) pairs.
fn macho_fat(slices: &[(u32, u32)]) -> Vec<u8> {
    let mut b = vec![0u8; 8 + slices.len() * 20];
    b[0..4].copy_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    b[4..8].copy_from_slice(&(slices.len() as u32).to_be_bytes());
    for (i, (cputype, offset)) in slices.iter().enumerate() {
        let off = 8 + i * 20;
        b[off..off + 4].copy_from_slice(&cputype.to_be_bytes());
        b[off + 8..off + 12].copy_from_slice(&offset.to_be_bytes());
    }
    b
}

const CPU_X86_64: u32 = 0x0100_0007;
const CPU_X86: u32 = 7;
const CPU_ARM64: u32 = 0x0100_000c;

// ---- ELF --------------------------------------------------------------------

#[test]
fn elf64_x86_64_runs_native() {
    let ins = inspect_bytes(&elf(2, false, 62));
    assert_eq!(ins.format, Format::Elf64);
    assert_eq!(ins.arch, Arch::X86_64);
    assert_eq!(ins.route, Route::Native);
    assert!(ins.is_routable());
    assert_eq!(ins.raw_machine, Some(62));
}

#[test]
fn elf64_aarch64_is_vm_later() {
    let ins = inspect_bytes(&elf(2, false, 183));
    assert_eq!(ins.format, Format::Elf64);
    assert_eq!(ins.arch, Arch::Aarch64);
    assert_eq!(ins.route, Route::VmLater);
    assert!(!ins.is_routable());
}

#[test]
fn elf64_big_endian_machine_is_read_big_endian() {
    // e.g. a big-endian ELF64 claiming x86-64: fields must be BE-read.
    let ins = inspect_bytes(&elf(2, true, 62));
    assert_eq!(ins.arch, Arch::X86_64);
    assert_eq!(ins.route, Route::Native);
}

#[test]
fn elf32_i386_is_native_per_spec() {
    // AI-SPEC §4 rule 1: elf + i386 -> native.
    let ins = inspect_bytes(&elf(1, false, 3));
    assert_eq!(ins.format, Format::Elf32);
    assert_eq!(ins.arch, Arch::I386);
    assert_eq!(ins.bits, 32);
    assert_eq!(ins.route, Route::Native);
    assert_eq!(ins.reason_code, ReasonCode::NativeElf);
}

#[test]
fn elf_no_arch_is_denied_unsupported() {
    let ins = inspect_bytes(&elf(2, false, 0));
    assert_eq!(ins.arch, Arch::None);
    assert_eq!(ins.route, Route::Deny);
    assert_eq!(ins.reason_code, ReasonCode::UnsupportedArch);
}

#[test]
fn elf_truncated_is_denied_not_panicked() {
    let ins = inspect_bytes(b"\x7fELF\x02\x01");
    assert_eq!(ins.format, Format::Malformed);
    assert_eq!(ins.route, Route::Deny);
}

// ---- PE / DOS ---------------------------------------------------------------

#[test]
fn pe32_plus_amd64_goes_to_wine() {
    let ins = inspect_bytes(&pe(0x8664, 0x20b));
    assert_eq!(ins.format, Format::Pe32Plus);
    assert_eq!(ins.arch, Arch::X86_64);
    assert_eq!(ins.route, Route::Wine);
    assert_eq!(ins.raw_machine, Some(0x8664));
}

#[test]
fn pe32_i386_goes_to_wine_wow64() {
    // Settled §4: Wine accepts i386 PE via WoW64, not amd64-only.
    let ins = inspect_bytes(&pe(0x014c, 0x10b));
    assert_eq!(ins.format, Format::Pe32);
    assert_eq!(ins.arch, Arch::I386);
    assert_eq!(ins.bits, 32);
    assert_eq!(ins.route, Route::Wine);
    assert_eq!(ins.reason_code, ReasonCode::WindowsPe);
    assert!(ins.reason.contains("WoW64"), "{}", ins.reason);
}

#[test]
fn pe_arm64_is_vm_later() {
    let ins = inspect_bytes(&pe(0xaa64, 0x20b));
    assert_eq!(ins.format, Format::Pe32Plus);
    assert_eq!(ins.arch, Arch::Aarch64);
    assert_eq!(ins.route, Route::VmLater);
}

#[test]
fn dos_mz_without_pe_goes_to_dos() {
    let ins = inspect_bytes(&dos_mz());
    assert_eq!(ins.format, Format::DosMz);
    assert_eq!(ins.arch, Arch::I8086);
    assert_eq!(ins.bits, 16);
    assert_eq!(ins.route, Route::Dos);
    assert_eq!(ins.reason_code, ReasonCode::DosBinary);
    assert_eq!(ins.format.spec_str(), "mz-dos");
    assert_eq!(ins.arch.spec_str(), "none");
    assert!(ins.is_routable());
}

#[test]
fn mz_with_wild_e_lfanew_is_still_dos() {
    let mut b = dos_mz();
    b[0x3c..0x40].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
    let ins = inspect_bytes(&b);
    assert_eq!(ins.format, Format::DosMz);
    assert_eq!(ins.route, Route::Dos);
}

#[test]
fn pe_signature_but_truncated_coff_is_denied() {
    let mut b = vec![0u8; 0x84];
    b[0] = b'M';
    b[1] = b'Z';
    b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    let ins = inspect_bytes(&b);
    assert_eq!(ins.format, Format::Malformed);
    assert_eq!(ins.route, Route::Deny);
}

// ---- Mach-O -----------------------------------------------------------------

#[test]
fn macho64_x86_64_goes_to_darling() {
    let ins = inspect_bytes(&macho_thin(true, false, CPU_X86_64));
    assert_eq!(ins.format, Format::MachO64);
    assert_eq!(ins.arch, Arch::X86_64);
    assert_eq!(ins.route, Route::Darling);
}

#[test]
fn macho64_arm64_is_vm_later_denied_now() {
    // §4 rule 5: Mach-O arm64/aarch64 -> vm-later/wrong-arch, not routable.
    let ins = inspect_bytes(&macho_thin(true, false, CPU_ARM64));
    assert_eq!(ins.format, Format::MachO64);
    assert_eq!(ins.arch, Arch::Aarch64);
    assert_eq!(ins.arch.as_str(), "aarch64");
    assert_eq!(ins.route, Route::VmLater);
    assert_eq!(ins.reason_code, ReasonCode::WrongArch);
    assert!(!ins.is_routable());
}

#[test]
fn macho32_i386_goes_to_darling_per_spec() {
    // AI-SPEC §4 rule 3: macho + i386 -> darling.
    let ins = inspect_bytes(&macho_thin(false, false, CPU_X86));
    assert_eq!(ins.format, Format::MachO32);
    assert_eq!(ins.arch, Arch::I386);
    assert_eq!(ins.route, Route::Darling);
    assert_eq!(ins.reason_code, ReasonCode::MacosMacho);
}

#[test]
fn macho_fat_i386_slice_only_goes_to_darling() {
    let ins = inspect_bytes(&macho_fat(&[(CPU_ARM64, 16384), (CPU_X86, 32768)]));
    assert_eq!(ins.arch, Arch::I386);
    assert_eq!(ins.bits, 32);
    assert_eq!(ins.route, Route::Darling);
    assert_eq!(ins.slice_offset, Some(32768));
}

#[test]
fn macho_fat_with_x86_64_slice_goes_to_darling() {
    let ins = inspect_bytes(&macho_fat(&[(CPU_ARM64, 16384), (CPU_X86_64, 32768)]));
    assert_eq!(ins.format, Format::MachOFat);
    assert_eq!(ins.arch, Arch::X86_64);
    assert_eq!(ins.route, Route::Darling);
    assert_eq!(ins.slice_offset, Some(32768));
}

#[test]
fn macho_fat_without_x86_64_is_vm_later() {
    let ins = inspect_bytes(&macho_fat(&[(CPU_ARM64, 16384)]));
    assert_eq!(ins.format, Format::MachOFat);
    assert_eq!(ins.arch, Arch::Aarch64);
    assert_eq!(ins.route, Route::VmLater);
    assert_eq!(ins.slice_offset, None);
}

#[test]
fn macho_fat_truncated_entries_are_denied() {
    let mut b = macho_fat(&[(CPU_X86_64, 4096), (CPU_ARM64, 8192)]);
    b.truncate(20); // header promises 2 entries, file holds ~half of one
    let ins = inspect_bytes(&b);
    assert_eq!(ins.format, Format::Malformed);
    assert_eq!(ins.route, Route::Deny);
}

#[test]
fn macho_fat_absurd_slice_count_is_denied() {
    let mut b = macho_fat(&[(CPU_X86_64, 4096)]);
    b[4..8].copy_from_slice(&9999u32.to_be_bytes());
    let ins = inspect_bytes(&b);
    assert_eq!(ins.route, Route::Deny);
}

// ---- unknown / JSON ---------------------------------------------------------

#[test]
fn unknown_magic_is_denied() {
    let ins = inspect_bytes(b"#!/bin/sh\necho hi\n");
    assert_eq!(ins.format, Format::Unknown);
    assert_eq!(ins.route, Route::Deny);
}

#[test]
fn empty_and_tiny_inputs_are_denied() {
    for b in [&b""[..], b"M", b"MZ", b"\x7fEL"] {
        assert_eq!(inspect_bytes(b).route, Route::Deny, "input {b:?}");
    }
}

#[test]
fn json_shape_and_escaping() {
    let ins = inspect_bytes(&elf(2, false, 62));
    let json = ins.to_json(Some("weird \"quoted\" \\ path"));
    assert!(json.contains("\"format\":\"elf64\""), "{json}");
    assert!(json.contains("\"arch\":\"x86_64\""), "{json}");
    assert!(json.contains("\"spec_format\":\"elf\""), "{json}");
    assert!(json.contains("\"spec_arch\":\"x86_64\""), "{json}");
    assert!(json.contains("\"bits\":64"), "{json}");
    assert!(json.contains("\"reason_code\":\"native-elf\""), "{json}");
    assert!(json.contains("\"route\":\"native\""), "{json}");
    assert!(json.contains("\"routable\":true"), "{json}");
    assert!(json.contains("\"raw_machine\":62"), "{json}");
    assert!(json.contains("\\\"quoted\\\""), "{json}");
    assert!(json.contains("\\\\ path"), "{json}");
}

// ---- descriptor router (AI-SPEC §4 vocab) -----------------------------------

#[test]
fn descriptor_spec_vectors() {
    // Mirrors universal-specs vectors/route/*.json.
    let cases = [
        ("elf", "x86_64", 64, Route::Native, "native-elf"),
        ("macho", "x86_64", 64, Route::Darling, "macos-macho"),
        ("mz-dos", "none", 16, Route::Dos, "dos-binary"),
        ("pe", "i386", 32, Route::Wine, "windows-pe"),
        ("pe", "aarch64", 64, Route::VmLater, "wrong-arch"),
        ("pe", "x86_64", 64, Route::Wine, "windows-pe"),
        ("unknown", "none", 0, Route::Deny, "unknown-format"),
    ];
    for (f, a, bits, route, code) in cases {
        let d = route_descriptor(f, a, bits);
        assert_eq!((d.route, d.reason_code.as_str()), (route, code), "{f}/{a}");
    }
}

#[test]
fn descriptor_alias_vocab_aligns() {
    // Guardian/engine spellings normalise to spec names, same routes.
    for (f, a) in [
        ("mz", "i8086"),
        ("mz", "i386"),
        ("com", "i8086"),
        ("com", "i386"),
        ("com", "none"),
        ("dos-mz", "none"),
    ] {
        let d = route_descriptor(f, a, 16);
        assert_eq!(d.route, Route::Dos, "{f}/{a}");
        assert_eq!(d.reason_code, ReasonCode::DosBinary);
    }
    assert_eq!(route_descriptor("mz", "i8086", 16).format, "mz-dos");
    assert_eq!(route_descriptor("mz", "i8086", 16).arch, "none");
    // PE i386 -> Wine (WoW64); Mach-O arm64 -> vm-later, denied now.
    assert_eq!(route_descriptor("pe", "i386", 32).route, Route::Wine);
    let d = route_descriptor("mach-o", "arm64", 64);
    assert_eq!((d.format, d.arch), ("macho", "aarch64"));
    assert_eq!(d.route, Route::VmLater);
    assert!(!d.route.is_routable());
    assert_eq!(route_descriptor("elf", "amd64", 64).route, Route::Native);
    assert_eq!(route_descriptor("elf", "i386", 32).route, Route::Native);
    assert_eq!(route_descriptor("mach-o", "i386", 32).route, Route::Darling);
}

#[test]
fn descriptor_inconsistent_and_unknown_vocab_deny() {
    // Bits are the arch-coherent width where one exists; these
    // format/arch pairings are inconsistent regardless of bits.
    for (f, a, bits) in [
        ("elf", "none", 0),
        ("pe", "none", 0),
        ("macho", "none", 0),
        ("mz", "aarch64", 64),
        ("com", "x86_64", 64),
    ] {
        let d = route_descriptor(f, a, bits);
        assert_eq!(d.route, Route::Deny, "{f}/{a}/{bits}");
        assert_eq!(d.reason_code, ReasonCode::UnsupportedArch, "{f}/{a}/{bits}");
    }
    // Never guess an engine for vocab we do not know.
    assert_eq!(route_descriptor("wasm", "wasm32", 32).route, Route::Deny);
    assert_eq!(route_descriptor("qemu", "x86_64", 64).route, Route::Deny);
}

// ---- CLI --------------------------------------------------------------------

fn temp_fixture(name: &str, bytes: &[u8]) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "universal-router-test-{}-{name}",
        std::process::id()
    ));
    fs::write(&path, bytes).unwrap();
    path
}

#[test]
fn cli_inspect_json_exit_0_for_routable() {
    let path = temp_fixture("elf64", &elf(2, false, 62));
    let out = Command::new(env!("CARGO_BIN_EXE_universal-router"))
        .args(["inspect", path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    let _ = fs::remove_file(&path);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("\"route\":\"native\""), "{stdout}");
}

#[test]
fn cli_inspect_exit_3_for_unknown() {
    let path = temp_fixture("unknown", b"not a binary at all.....");
    let out = Command::new(env!("CARGO_BIN_EXE_universal-router"))
        .args(["inspect", path.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = fs::remove_file(&path);
    assert_eq!(out.status.code(), Some(3));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("route:      deny"), "{stdout}");
}

#[test]
fn cli_missing_file_exit_1() {
    let out = Command::new(env!("CARGO_BIN_EXE_universal-router"))
        .args(["inspect", "/nonexistent/universal-router-nope"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn cli_usage_error_exit_1() {
    let out = Command::new(env!("CARGO_BIN_EXE_universal-router"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

// ---- sniffer/descriptor coherence -------------------------------------------
// Header fields that disagree on width (class/magic vs machine) must
// not produce a verdict its own spec descriptor would deny: the
// descriptor router denies incoherent bits as unsupported-arch, so
// the sniffer denies the lying header the same way, keeping the
// parsed format/arch/bits for diagnosis.

#[test]
fn incoherent_width_headers_deny_instead_of_routing() {
    let cases: Vec<(Vec<u8>, Format, Arch, u8)> = vec![
        (elf(1, false, 62), Format::Elf32, Arch::X86_64, 32),
        (elf(2, false, 3), Format::Elf64, Arch::I386, 64),
        (pe(0x014c, 0x20b), Format::Pe32Plus, Arch::I386, 64),
        (pe(0x8664, 0x10b), Format::Pe32, Arch::X86_64, 32),
        (
            macho_thin(false, false, CPU_X86_64),
            Format::MachO32,
            Arch::X86_64,
            32,
        ),
        (
            macho_thin(true, false, CPU_X86),
            Format::MachO64,
            Arch::I386,
            64,
        ),
    ];
    for (bytes, format, arch, bits) in cases {
        let ins = inspect_bytes(&bytes);
        assert_eq!((ins.format, ins.arch, ins.bits), (format, arch, bits));
        assert_eq!(ins.route, Route::Deny, "{format}/{arch}");
        assert_eq!(ins.reason_code, ReasonCode::UnsupportedArch);
        assert!(!ins.is_routable());
        assert!(ins.reason.contains("incoherent"), "{}", ins.reason);
        assert!(ins.raw_machine.is_some(), "diagnosis kept: {ins:?}");
        // The descriptor re-derivation now agrees with the sniffer.
        let d = route_descriptor(ins.format.spec_str(), ins.arch.spec_str(), ins.bits);
        assert_eq!((d.route, d.reason_code), (ins.route, ins.reason_code));
    }
}

#[test]
fn incoherent_foreign_headers_deny_not_vm_later() {
    // Bits coherence is checked before wrong-arch in the descriptor
    // router (elf/aarch64/32 denies, it is not vm-later); sniffed
    // foreign headers with a lying width follow the same order.
    for bytes in [
        elf(1, false, 183),                  // elf32 + aarch64
        pe(0xaa64, 0x10b),                   // pe32 + arm64
        macho_thin(false, false, CPU_ARM64), // mach-o32 + arm64
        pe(0x01f0, 0x107),                   // pe-other + other arch
    ] {
        let ins = inspect_bytes(&bytes);
        assert_eq!(ins.route, Route::Deny, "{ins:?}");
        assert_eq!(ins.reason_code, ReasonCode::UnsupportedArch, "{ins:?}");
    }
    // Coherent foreign headers still vm-later (denied now).
    assert_eq!(inspect_bytes(&elf(2, false, 183)).route, Route::VmLater);
    assert_eq!(inspect_bytes(&pe(0xaa64, 0x20b)).route, Route::VmLater);
}

#[test]
fn pe_other_bits_come_from_arch_and_route() {
    // Optional-header magic neither PE32 nor PE32+ (e.g. ROM image
    // 0x107): pe-other implies no width, so the arch carries bits —
    // never 0, which no known format/arch descriptor may carry.
    let ins = inspect_bytes(&pe(0x8664, 0x107));
    assert_eq!(ins.format, Format::PeOther);
    assert_eq!(
        (ins.arch, ins.bits, ins.route),
        (Arch::X86_64, 64, Route::Wine)
    );
    let d = route_descriptor(ins.format.spec_str(), ins.arch.spec_str(), ins.bits);
    assert_eq!(d.route, Route::Wine);

    let ins = inspect_bytes(&pe(0x014c, 0x107));
    assert_eq!(
        (ins.arch, ins.bits, ins.route),
        (Arch::I386, 32, Route::Wine)
    );

    let ins = inspect_bytes(&pe(0xaa64, 0x107));
    assert_eq!(
        (ins.arch, ins.bits, ins.route),
        (Arch::Aarch64, 64, Route::VmLater)
    );
}
