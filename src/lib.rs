//! universal-router: format/architecture detection and route decisions.
//!
//! Target host: Debian Trixie x86_64 (amd64). Strategy is API translation
//! first, not emulation:
//!
//! | Input                              | Route      |
//! |------------------------------------|------------|
//! | ELF64, `e_machine` = x86-64 (62)   | `Native`   |
//! | PE32+ (machine `0x8664`)           | `Wine`     |
//! | PE32 (machine `0x14c`, i386)       | `Wine` (WoW64 / wine32) |
//! | Mach-O 64 thin, x86_64             | `Darling`  |
//! | Mach-O fat with an x86_64 slice    | `Darling` (slice offset reported) |
//! | DOS MZ with no PE signature        | `Dos`      |
//! | No known magic, `*.com` name, 1..=65280 bytes | `Dos` (extension-sourced, see below) |
//! | Recognised format, wrong arch      | `VmLater` (denied now, VM is a later round) |
//! | Unknown or malformed/truncated     | `Deny`     |
//!
//! Vocabulary follows AI-SPEC.md §4 (`universal-specs`): descriptor
//! `format`/`arch`/`bits`, decision `route` + `reason` code. Detailed
//! header facts (`elf64`, `pe32+`, `mach-o-fat`, `i8086`) are kept
//! alongside the canonical spec names (`elf`, `pe`, `macho`, `mz-dos`,
//! `com`; `x86_64`/`i386`/`aarch64`/`arm`/`other`/`none`) via
//! `spec_str()`, and [`route_descriptor`] is the pure §4 router over
//! descriptor strings, accepting the guardian/engine aliases (`mz`,
//! `mach-o`, `amd64`, `arm64`, `i8086`) and normalising them.
//! The router core never consults a filename. The one accepted
//! exception (the maintainers, AI-SPEC §8) lives in the *sniffer*:
//! [`inspect_named`] may emit a `com`/`none`/16 descriptor iff no
//! known magic matched, the filename extension is `.com`
//! (case-insensitive), and the file size is 1..=65280 bytes. A
//! `.COM` has no magic, so those bytes are not verified as code —
//! a renamed text file routes `dos` too, a documented risk the
//! guardian's §5 defaults still gate. Provenance is recorded
//! honestly in [`Inspection::format_source`] (`"extension"`, vs
//! `"magic"` for header-proved formats) and in every JSON output,
//! so no consumer can mistake an extension assertion for detection.
//! [`inspect_bytes`] takes no filename and therefore never emits
//! `com`.
//!
//! Detection is otherwise by magic + header parse only. Nothing
//! here executes, loads, or trusts the inspected bytes beyond
//! reading fixed header fields, and every read is bounds-checked:
//! truncated input yields `Deny`, never a panic. std-only, no
//! dependencies.
//!
//! [`desktop`] adds dry-run desktop-integration prep: given a binary
//! path and its route decision it *plans* the per-binary freedesktop
//! `.desktop` entry content, writing nothing. Shared files (dirs,
//! the single `universal.desktop` handler, mime XML, `mimeapps.list`
//! defaults) are universal-installer's to place/write. The launcher
//! command in the planned `Exec` line is `universal-launcher`
//! (settled 2026-12-30; installer is
//! `universal-installer`).
//! Headless: the JSON report and desktop-entry plan are consumed by
//! the launcher and surfaced in the desktop UI.

use std::fmt;

pub mod desktop;

pub use desktop::{
    escape_desktop_string, escape_exec_arg, mime_type_for_format, plan_desktop_entry,
    plan_desktop_entry_with_format_source, DesktopEntryOutcome, DesktopEntryPlan, PlannedFile,
    LAUNCHER_NAME, SHARED_HANDLER_FILE_NAME,
};

/// Largest plausible DOS `.COM` image: one 64 KiB segment minus the
/// 256-byte PSP (`0xFF00`). The extension-sourced sniffer rule
/// (AI-SPEC §8) accepts sizes 1..=[`COM_MAX_SIZE`] only.
pub const COM_MAX_SIZE: u64 = 65_280;

/// Executable container format, as far as the header proves it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Elf64,
    Elf32,
    Pe32Plus,
    Pe32,
    /// PE signature present but optional-header magic is neither PE32 nor
    /// PE32+ (e.g. ROM image `0x107`, or absent optional header).
    PeOther,
    MachO64,
    MachO32,
    MachOFat,
    MachOFat64,
    /// `MZ` with no PE signature at `e_lfanew`.
    DosMz,
    /// DOS `.COM`: no magic exists. Produced only by the
    /// extension-sourced sniffer rule in [`inspect_named`]
    /// (provenance [`FormatSource::Extension`]), or asserted by a
    /// caller as a descriptor; never proved by the bytes.
    Com,
    Unknown,
    /// A known magic whose header is truncated or inconsistent.
    Malformed,
}

impl Format {
    /// Stable string form used in JSON reports and the UI.
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Elf64 => "elf64",
            Format::Elf32 => "elf32",
            Format::Pe32Plus => "pe32+",
            Format::Pe32 => "pe32",
            Format::PeOther => "pe-other",
            Format::MachO64 => "mach-o64",
            Format::MachO32 => "mach-o32",
            Format::MachOFat => "mach-o-fat",
            Format::MachOFat64 => "mach-o-fat64",
            Format::DosMz => "dos-mz",
            Format::Com => "com",
            Format::Unknown => "unknown",
            Format::Malformed => "malformed",
        }
    }
}

impl Format {
    /// Canonical AI-SPEC §4 descriptor name.
    pub fn spec_str(self) -> &'static str {
        match self {
            Format::Elf64 | Format::Elf32 => "elf",
            Format::Pe32Plus | Format::Pe32 | Format::PeOther => "pe",
            Format::MachO64 | Format::MachO32 | Format::MachOFat | Format::MachOFat64 => "macho",
            Format::DosMz => "mz-dos",
            Format::Com => "com",
            Format::Unknown | Format::Malformed => "unknown",
        }
    }
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Provenance of a format verdict: how the format is known, stated
/// honestly so an assertion is never dressed up as detection.
/// Serialised as `format_source` in inspection and desktop-plan
/// JSON (and `X-Universal-FormatSource` in planned entries).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatSource {
    /// Proved by magic bytes + header parse (including a known
    /// magic whose header then proved malformed).
    Magic,
    /// Asserted from the `.com` filename extension alone, under
    /// the AI-SPEC §8 sniffer rule; the bytes proved nothing.
    Extension,
    /// Asserted by a caller-supplied descriptor
    /// ([`route_descriptor`] / [`plan_desktop_entry`]); this crate
    /// did not inspect the file.
    Descriptor,
    /// No format was established (unknown bytes).
    None,
}

impl FormatSource {
    /// Stable string form used in JSON reports and the UI.
    pub fn as_str(self) -> &'static str {
        match self {
            FormatSource::Magic => "magic",
            FormatSource::Extension => "extension",
            FormatSource::Descriptor => "descriptor",
            FormatSource::None => "none",
        }
    }
}

impl fmt::Display for FormatSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// CPU architecture named by the header (or the slice we would run).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    I386,
    /// 16-bit x86 (DOS MZ/.COM). Spec descriptor arch is `none`;
    /// guardian/engine vocabulary names it `i8086`.
    I8086,
    Aarch64,
    Arm,
    /// Recognised container, architecture value we do not name.
    Other(u32),
    /// Header explicitly names no architecture (machine field 0).
    None,
    Unknown,
}

impl Arch {
    /// Stable string form used in JSON reports and the UI.
    pub fn as_str(self) -> &'static str {
        match self {
            Arch::X86_64 => "x86_64",
            Arch::I386 => "i386",
            Arch::I8086 => "i8086",
            // Engines/guardian also say `arm64`; spec name is canonical.
            Arch::Aarch64 => "aarch64",
            Arch::Arm => "arm",
            Arch::Other(_) => "other",
            Arch::None => "none",
            Arch::Unknown => "unknown",
        }
    }
}

impl Arch {
    /// Canonical AI-SPEC §4 descriptor name (`i8086`/`unknown` -> `none`).
    pub fn spec_str(self) -> &'static str {
        match self {
            Arch::I8086 | Arch::Unknown => "none",
            a => a.as_str(),
        }
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Arch::Other(v) => write!(f, "other(0x{v:x})"),
            a => f.write_str(a.as_str()),
        }
    }
}

/// Where the binary should go. Only the first four are routable today.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Native,
    Wine,
    Darling,
    Dos,
    /// Recognised, but not for this CPU: denied now, VM route is later work.
    VmLater,
    /// Unknown or malformed: never route.
    Deny,
}

impl Route {
    /// Stable string form used in JSON reports and the UI.
    pub fn as_str(self) -> &'static str {
        match self {
            Route::Native => "native",
            Route::Wine => "wine",
            Route::Darling => "darling",
            Route::Dos => "dos",
            Route::VmLater => "vm-later",
            Route::Deny => "deny",
        }
    }

    /// Whether this result may proceed to an engine launch plan.
    pub fn is_routable(self) -> bool {
        matches!(
            self,
            Route::Native | Route::Wine | Route::Darling | Route::Dos
        )
    }
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// AI-SPEC §4 decision reason codes (the only values allowed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasonCode {
    NativeElf,
    WindowsPe,
    MacosMacho,
    DosBinary,
    UnknownFormat,
    WrongArch,
    UnsupportedArch,
}

impl ReasonCode {
    /// Stable string form used in JSON reports and the UI.
    pub fn as_str(self) -> &'static str {
        match self {
            ReasonCode::NativeElf => "native-elf",
            ReasonCode::WindowsPe => "windows-pe",
            ReasonCode::MacosMacho => "macos-macho",
            ReasonCode::DosBinary => "dos-binary",
            ReasonCode::UnknownFormat => "unknown-format",
            ReasonCode::WrongArch => "wrong-arch",
            ReasonCode::UnsupportedArch => "unsupported-arch",
        }
    }
}

impl fmt::Display for ReasonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Pure §4 decision over a descriptor: canonical spec names out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub format: &'static str,
    pub arch: &'static str,
    pub bits: u8,
    pub route: Route,
    pub reason_code: ReasonCode,
}

/// Normalise a descriptor format alias to its §4 name, if known,
/// retaining any width the alias itself implies. Guardian/engine
/// spellings: `mz`, `mach-o`. Detailed header names (`elf64`,
/// `pe32+`, `dos-mz`, ...) are accepted too, and their implied bits
/// must agree with the descriptor bits (see [`route_descriptor`]).
/// `mach-o-fat`/`mach-o-fat64` imply no bits: the fat/fat64 name
/// describes the slice-table entry width, not the selected slice's
/// arch width (a fat binary can carry an x86_64 slice, a fat64 an
/// i386 one — the sniffer reports the slice's bits). `pe-other`
/// likewise implies no width: its optional-header magic is neither
/// PE32 nor PE32+, so the arch alone carries the width.
fn canonical_format(f: &str) -> Option<(&'static str, Option<u8>)> {
    Some(match f {
        "elf" => ("elf", None),
        "elf64" => ("elf", Some(64)),
        "elf32" => ("elf", Some(32)),
        "pe" | "pe-other" => ("pe", None),
        "pe32+" => ("pe", Some(64)),
        "pe32" => ("pe", Some(32)),
        "macho" | "mach-o" | "mach-o-fat" | "mach-o-fat64" => ("macho", None),
        "mach-o64" => ("macho", Some(64)),
        "mach-o32" => ("macho", Some(32)),
        "mz-dos" | "mz" | "dos-mz" => ("mz-dos", Some(16)),
        "com" => ("com", Some(16)),
        "unknown" | "malformed" => ("unknown", None),
        _ => return None,
    })
}

/// Normalise a descriptor arch alias to its §4 name, if known,
/// retaining any width the alias itself implies. `i8086` is DOS
/// 16-bit x86: spec arch `none`, but the alias implies 16 bits and
/// the descriptor bits must agree.
fn canonical_arch(a: &str) -> Option<(&'static str, Option<u8>)> {
    Some(match a {
        "x86_64" | "amd64" => ("x86_64", None),
        "i386" | "x86" => ("i386", None),
        "aarch64" | "arm64" => ("aarch64", None),
        "arm" => ("arm", None),
        "other" => ("other", None),
        "none" | "unknown" => ("none", None),
        "i8086" => ("none", Some(16)),
        _ => return None,
    })
}

/// Bits coherence: the descriptor bits must match the arch, and any
/// width implied by the format/arch alias spellings. `x86_64` and
/// `aarch64` require 64; `i386` and `arm` require 32, except DOS
/// (`mz-dos`/`com`) on `none`/`i386`, which requires 16; `other`
/// allows 32 or 64 only; `none` outside DOS has no coherent bits.
/// Anything else — including 0 for a known format/arch — is
/// incoherent and denies as `unsupported-arch`.
fn bits_coherent(
    format: &str,
    arch: &str,
    format_bits: Option<u8>,
    arch_bits: Option<u8>,
    bits: u8,
) -> bool {
    if matches!(format_bits, Some(b) if b != bits) {
        return false;
    }
    if matches!(arch_bits, Some(b) if b != bits) {
        return false;
    }
    match arch {
        "x86_64" | "aarch64" => bits == 64,
        "i386" if matches!(format, "mz-dos" | "com") => bits == 16,
        "i386" | "arm" => bits == 32,
        "other" => matches!(bits, 32 | 64),
        "none" => matches!(format, "mz-dos" | "com") && bits == 16,
        _ => false,
    }
}

/// The AI-SPEC §4 router as a pure function over descriptor strings.
/// Checks in order: unknown format (or unrecognised vocab) denies as
/// `unknown-format` first — a coherent unknown descriptor is
/// `unknown`/`none`/0, but the verdict does not wait on bits; then
/// bits coherence (see `bits_coherent`, incl. widths implied by
/// aliases like `elf64`, `pe32+`, `mach-o32`, `i8086`), incoherent
/// bits denying as `unsupported-arch` before any route is considered
/// (so `elf`/`aarch64`/32 denies, it is not `vm-later`); then the
/// route rules: elf/pe/macho on x86_64|i386 route native/wine
/// (i386 PE via WoW64)/darling; `mz`/`mz-dos`/`com` on
/// i8086|i386|none route dos; known format on aarch64|arm|other
/// (incl. Mach-O arm64) is `vm-later`/`wrong-arch` — denied now,
/// never routable; anything else inconsistent denies as
/// `unsupported-arch`. The router never guesses an engine.
pub fn route_descriptor(format: &str, arch: &str, bits: u8) -> Decision {
    let ((format, format_bits), (arch, arch_bits)) =
        match (canonical_format(format), canonical_arch(arch)) {
            (Some(f), Some(a)) => (f, a),
            (f, a) => {
                return Decision {
                    format: f.map_or("unknown", |(name, _)| name),
                    arch: a.map_or("none", |(name, _)| name),
                    bits,
                    route: Route::Deny,
                    reason_code: ReasonCode::UnknownFormat,
                }
            }
        };
    // Unknown format first, before bits: unknown never guesses,
    // whatever arch/bits are claimed alongside it.
    if format == "unknown" {
        return Decision {
            format,
            arch,
            bits,
            route: Route::Deny,
            reason_code: ReasonCode::UnknownFormat,
        };
    }
    // Then bits coherence, before route/wrong-arch.
    if !bits_coherent(format, arch, format_bits, arch_bits, bits) {
        return Decision {
            format,
            arch,
            bits,
            route: Route::Deny,
            reason_code: ReasonCode::UnsupportedArch,
        };
    }
    let x86 = matches!(arch, "x86_64" | "i386");
    let (route, reason_code) = match format {
        "elf" if x86 => (Route::Native, ReasonCode::NativeElf),
        "pe" if x86 => (Route::Wine, ReasonCode::WindowsPe),
        "macho" if x86 => (Route::Darling, ReasonCode::MacosMacho),
        // DOS: arch none in spec vocab, i8086/i386 in guardian vocab
        // (both normalise to none/i386 above); x86_64 DOS is a lie.
        "mz-dos" | "com" if matches!(arch, "none" | "i386") => (Route::Dos, ReasonCode::DosBinary),
        "elf" | "pe" | "macho" if matches!(arch, "aarch64" | "arm" | "other") => {
            (Route::VmLater, ReasonCode::WrongArch)
        }
        _ => (Route::Deny, ReasonCode::UnsupportedArch),
    };
    Decision {
        format,
        arch,
        bits,
        route,
        reason_code,
    }
}

/// One route decision. This struct is the whole product of round 1:
/// later rounds consume it to actually launch Wine/Darling/DOS/native.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspection {
    pub format: Format,
    pub arch: Arch,
    /// How `format` is known: `magic` for header-proved formats,
    /// `extension` for the §8 `.com` assertion, `none` when no
    /// format was established.
    pub format_source: FormatSource,
    pub route: Route,
    /// Descriptor bits (§4): 16, 32, 64, or 0 when unknown/none.
    pub bits: u8,
    /// §4 reason code; `reason` below is the human-readable text.
    pub reason_code: ReasonCode,
    /// Human-readable justification, stable enough to show a user.
    pub reason: String,
    /// Raw machine field as read: ELF `e_machine`, PE COFF `Machine`,
    /// or Mach-O `cputype` (of the selected slice for fat binaries).
    pub raw_machine: Option<u32>,
    /// For fat Mach-O: byte offset of the selected x86_64 slice.
    pub slice_offset: Option<u64>,
    /// Size of the inspected input (CLI sets this to the real file size
    /// when it only read a header window).
    pub file_size: u64,
}

impl Inspection {
    /// Construct a new value with the given fields.
    fn new(format: Format, arch: Arch, route: Route, reason: impl Into<String>) -> Self {
        // Bits/reason_code derive from the same §4 table the pure
        // descriptor router uses, so sniffed and descriptor decisions
        // cannot drift apart.
        let bits = match format {
            Format::Elf64 | Format::Pe32Plus | Format::MachO64 | Format::MachOFat64 => 64,
            Format::Elf32 | Format::Pe32 | Format::MachO32 | Format::MachOFat => 32,
            Format::DosMz | Format::Com => 16,
            Format::PeOther | Format::Unknown | Format::Malformed => 0,
        };
        let reason_code = match route {
            Route::Native => ReasonCode::NativeElf,
            Route::Wine => ReasonCode::WindowsPe,
            Route::Darling => ReasonCode::MacosMacho,
            Route::Dos => ReasonCode::DosBinary,
            Route::VmLater => ReasonCode::WrongArch,
            Route::Deny if format == Format::Unknown => ReasonCode::UnknownFormat,
            Route::Deny => ReasonCode::UnsupportedArch,
        };
        Inspection {
            format,
            arch,
            // Magic-proved by construction here; the one
            // extension-sourced verdict overrides this after
            // construction (see `inspect_named`).
            format_source: if format == Format::Unknown {
                FormatSource::None
            } else {
                FormatSource::Magic
            },
            route,
            bits,
            reason_code,
            reason: reason.into(),
            raw_machine: None,
            slice_offset: None,
            file_size: 0,
        }
    }

    /// Whether this result may proceed to an engine launch plan.
    pub fn is_routable(&self) -> bool {
        self.route.is_routable()
    }

    /// Hand-rolled JSON (std-only). `path` is included when given.
    pub fn to_json(&self, path: Option<&str>) -> String {
        let mut s = String::from("{");
        if let Some(p) = path {
            s.push_str(&format!("\"path\":{},", json_string(p)));
        }
        s.push_str(&format!(
            "\"format\":{},\"arch\":{},\"spec_format\":{},\"spec_arch\":{},\"bits\":{},\"format_source\":{},\"route\":{},\"routable\":{},\"reason_code\":{},\"reason\":{},\"file_size\":{}",
            json_string(self.format.as_str()),
            json_string(&self.arch.to_string()),
            json_string(self.format.spec_str()),
            json_string(self.arch.spec_str()),
            self.bits,
            json_string(self.format_source.as_str()),
            json_string(self.route.as_str()),
            self.is_routable(),
            json_string(self.reason_code.as_str()),
            json_string(&self.reason),
            self.file_size,
        ));
        match self.raw_machine {
            Some(v) => s.push_str(&format!(
                ",\"raw_machine\":{v},\"raw_machine_hex\":\"0x{v:x}\""
            )),
            None => s.push_str(",\"raw_machine\":null"),
        }
        match self.slice_offset {
            Some(v) => s.push_str(&format!(",\"slice_offset\":{v}")),
            None => s.push_str(",\"slice_offset\":null"),
        }
        s.push('}');
        s
    }
}

/// Render a string as a quoted, escaped JSON string.
pub(crate) fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ---- bounds-checked little/big-endian reads --------------------------------

/// Read a 16-bit integer at an offset, honouring byte order.
fn u16_at(b: &[u8], off: usize, big_endian: bool) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    let a = [s[0], s[1]];
    Some(if big_endian {
        u16::from_be_bytes(a)
    } else {
        u16::from_le_bytes(a)
    })
}

/// Read a 32-bit integer at an offset, honouring byte order.
fn u32_at(b: &[u8], off: usize, big_endian: bool) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    let a = [s[0], s[1], s[2], s[3]];
    Some(if big_endian {
        u32::from_be_bytes(a)
    } else {
        u32::from_le_bytes(a)
    })
}

/// Read a 64-bit integer at an offset, honouring byte order.
fn u64_at(b: &[u8], off: usize, big_endian: bool) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(if big_endian {
        u64::from_be_bytes(a)
    } else {
        u64::from_le_bytes(a)
    })
}

// ---- arch value maps --------------------------------------------------------

const ELF_EM_X86_64: u16 = 62;
const ELF_EM_386: u16 = 3;
const ELF_EM_ARM: u16 = 40;
const ELF_EM_AARCH64: u16 = 183;

const PE_MACHINE_I386: u16 = 0x014c;
const PE_MACHINE_AMD64: u16 = 0x8664;
const PE_MACHINE_ARM: u16 = 0x01c0;
const PE_MACHINE_ARMNT: u16 = 0x01c4;
const PE_MACHINE_ARM64: u16 = 0xaa64;

const CPU_TYPE_X86: u32 = 7;
const CPU_TYPE_ARM: u32 = 12;
const CPU_ARCH_ABI64: u32 = 0x0100_0000;
const CPU_TYPE_X86_64: u32 = CPU_ARCH_ABI64 | CPU_TYPE_X86; // 0x0100_0007
const CPU_TYPE_ARM64: u32 = CPU_ARCH_ABI64 | CPU_TYPE_ARM; // 0x0100_000c

/// Map an ELF `e_machine` value to the router architecture.
fn arch_from_elf_machine(m: u16) -> Arch {
    match m {
        0 => Arch::None,
        ELF_EM_X86_64 => Arch::X86_64,
        ELF_EM_386 => Arch::I386,
        ELF_EM_ARM => Arch::Arm,
        ELF_EM_AARCH64 => Arch::Aarch64,
        other => Arch::Other(other as u32),
    }
}

/// Map a PE machine type to the router architecture.
fn arch_from_pe_machine(m: u16) -> Arch {
    match m {
        0 => Arch::None, // IMAGE_FILE_MACHINE_UNKNOWN
        PE_MACHINE_AMD64 => Arch::X86_64,
        PE_MACHINE_I386 => Arch::I386,
        PE_MACHINE_ARM | PE_MACHINE_ARMNT => Arch::Arm,
        PE_MACHINE_ARM64 => Arch::Aarch64,
        other => Arch::Other(other as u32),
    }
}

/// Map a Mach-O CPU type to the router architecture.
fn arch_from_cpu_type(c: u32) -> Arch {
    match c {
        0 => Arch::None,
        CPU_TYPE_X86_64 => Arch::X86_64,
        CPU_TYPE_X86 => Arch::I386,
        CPU_TYPE_ARM64 => Arch::Aarch64,
        CPU_TYPE_ARM => Arch::Arm,
        other => Arch::Other(other),
    }
}

// ---- per-format inspection --------------------------------------------------

/// Build a deny inspection for malformed input, naming the defect.
fn malformed(what: &str) -> Inspection {
    Inspection::new(
        Format::Malformed,
        Arch::Unknown,
        Route::Deny,
        format!("malformed or truncated {what} header; refusing to route"),
    )
}

/// Inspect ELF header bytes and decide the route.
fn inspect_elf(b: &[u8]) -> Inspection {
    // e_ident: magic(4) EI_CLASS(1) EI_DATA(1) EI_VERSION(1) ...
    let class = match b.get(4) {
        Some(&c) => c,
        None => return malformed("ELF"),
    };
    let big_endian = match b.get(5) {
        Some(1) => false,
        Some(2) => true,
        _ => return malformed("ELF (bad EI_DATA)"),
    };
    // e_type at 16, e_machine at 18.
    let machine = match u16_at(b, 18, big_endian) {
        Some(m) => m,
        None => return malformed("ELF"),
    };
    let arch = arch_from_elf_machine(machine);
    let format = match class {
        2 => Format::Elf64,
        1 => Format::Elf32,
        _ => return malformed("ELF (bad EI_CLASS)"),
    };
    // §4 rule 1: elf + x86_64/i386 -> native (bits from EI_CLASS).
    let mut ins = match arch {
        Arch::X86_64 | Arch::I386 => Inspection::new(
            format,
            arch,
            Route::Native,
            format!("ELF {arch}: run natively on Debian amd64"),
        ),
        Arch::None => Inspection::new(
            format,
            arch,
            Route::Deny,
            "ELF with no architecture (e_machine 0): refusing to route",
        ),
        _ => Inspection::new(
            format,
            arch,
            Route::VmLater,
            format!("ELF for {arch}, not x86_64/i386: denied now, VM route is later work"),
        ),
    };
    ins.raw_machine = Some(machine as u32);
    ins
}

/// Inspect MZ/DOS header bytes and decide the route.
fn inspect_mz(b: &[u8]) -> Inspection {
    // DOS header is 64 bytes; e_lfanew (u32 LE) sits at 0x3c. A shorter
    // MZ file, or one whose e_lfanew does not point at "PE\0\0", is DOS.
    // (Old DOS binaries may carry arbitrary bytes at 0x3c; only an exact
    // PE signature promotes a file out of the DOS route.)
    let pe_off = match u32_at(b, 0x3c, false) {
        Some(v) => v as usize,
        None => {
            return Inspection::new(
                Format::DosMz,
                Arch::I8086,
                Route::Dos,
                "DOS MZ executable (short header, no PE signature): route to DOS emulator",
            )
        }
    };
    let sig = pe_off.checked_add(4).and_then(|end| b.get(pe_off..end));
    if sig != Some(b"PE\0\0".as_slice()) {
        return Inspection::new(
            Format::DosMz,
            Arch::I8086,
            Route::Dos,
            "DOS MZ executable (no PE signature at e_lfanew): route to DOS emulator",
        );
    }
    // COFF header follows the signature: Machine(u16) at +4,
    // SizeOfOptionalHeader(u16) at +20; optional header starts at +24,
    // its Magic(u16) distinguishes PE32 (0x10b) from PE32+ (0x20b).
    let machine = match u16_at(b, pe_off + 4, false) {
        Some(m) => m,
        None => return malformed("PE"),
    };
    let opt_size = u16_at(b, pe_off + 20, false).unwrap_or(0);
    let opt_magic = if opt_size >= 2 {
        u16_at(b, pe_off + 24, false)
    } else {
        None
    };
    let format = match opt_magic {
        Some(0x20b) => Format::Pe32Plus,
        Some(0x10b) => Format::Pe32,
        _ => Format::PeOther,
    };
    let arch = arch_from_pe_machine(machine);
    // §4 rule 2: pe + x86_64/i386 -> wine; i386 is WoW64, not amd64-only.
    let mut ins = match arch {
        Arch::X86_64 => Inspection::new(
            format,
            arch,
            Route::Wine,
            "Windows PE x86_64: route to Wine (API translation)",
        ),
        Arch::I386 => Inspection::new(
            format,
            arch,
            Route::Wine,
            "Windows PE i386: route to Wine (WoW64 / wine32)",
        ),
        Arch::None => Inspection::new(
            format,
            arch,
            Route::Deny,
            "Windows PE with no architecture (Machine 0): refusing to route",
        ),
        _ => Inspection::new(
            format,
            arch,
            Route::VmLater,
            format!("Windows PE for {arch}, not x86/x86_64: denied now, VM route is later work"),
        ),
    };
    ins.raw_machine = Some(machine as u32);
    ins
}

/// Inspect a thin Mach-O header and decide the route.
fn inspect_macho_thin(b: &[u8], is64: bool, big_endian: bool) -> Inspection {
    // mach_header: magic(4) cputype(4) cpusubtype(4) ...
    let cputype = match u32_at(b, 4, big_endian) {
        Some(c) => c,
        None => return malformed("Mach-O"),
    };
    let arch = arch_from_cpu_type(cputype);
    let format = if is64 {
        Format::MachO64
    } else {
        Format::MachO32
    };
    // §4 rule 3/5: macho + x86_64/i386 -> darling; aarch64 (arm64)
    // and other foreign arch -> vm-later (denied now, not routable).
    let mut ins = match arch {
        Arch::X86_64 | Arch::I386 => Inspection::new(
            format,
            arch,
            Route::Darling,
            format!("Mach-O {arch}: route to Darling (API translation)"),
        ),
        Arch::None => Inspection::new(
            format,
            arch,
            Route::Deny,
            "Mach-O with no architecture (cputype 0): refusing to route",
        ),
        _ => Inspection::new(
            format,
            arch,
            Route::VmLater,
            format!(
                "Mach-O {} for {arch}: denied now, VM route is later work",
                if is64 { "64" } else { "32" }
            ),
        ),
    };
    ins.raw_machine = Some(cputype);
    ins
}

/// Inspect a fat Mach-O header and decide the route.
fn inspect_macho_fat(b: &[u8], is64: bool, big_endian: bool) -> Inspection {
    // fat_header: magic(4) nfat_arch(4); then nfat_arch entries of
    // fat_arch (20 bytes) or fat64_arch (32 bytes), cputype first.
    let nfat = match u32_at(b, 4, big_endian) {
        Some(n) => n,
        None => return malformed("Mach-O fat"),
    };
    // Real fat binaries carry a handful of slices; a huge count means the
    // header is lying, so treat it as malformed rather than scanning on.
    if nfat == 0 || nfat > 64 {
        return malformed("Mach-O fat (implausible slice count)");
    }
    let entry_size = if is64 { 32 } else { 20 };
    let format = if is64 {
        Format::MachOFat64
    } else {
        Format::MachOFat
    };
    // The whole slice table must be present before we trust any of it:
    // a truncated table is a lying header, even if slice 0 looks routable.
    let table_end = 8usize.saturating_add((nfat as usize).saturating_mul(entry_size));
    if b.len() < table_end {
        return malformed("Mach-O fat");
    }
    let mut first_arch = Arch::Unknown;
    // Prefer an x86_64 slice; fall back to an i386 slice (§4 rule 3).
    let mut i386_slice: Option<(u32, u64)> = None;
    for i in 0..nfat as usize {
        let off = 8 + i * entry_size;
        let cputype = match u32_at(b, off, big_endian) {
            Some(c) => c,
            None => return malformed("Mach-O fat"),
        };
        let arch = arch_from_cpu_type(cputype);
        if i == 0 {
            first_arch = arch;
        }
        if matches!(arch, Arch::X86_64 | Arch::I386) {
            // Slice offset: fat_arch offset(u32) at +8; fat64_arch
            // offset(u64) at +8. Missing offset field = truncated entry.
            let slice_offset = if is64 {
                u64_at(b, off + 8, big_endian)
            } else {
                u32_at(b, off + 8, big_endian).map(|v| v as u64)
            };
            let slice_offset = match slice_offset {
                Some(v) => v,
                None => return malformed("Mach-O fat"),
            };
            if arch == Arch::I386 {
                i386_slice.get_or_insert((cputype, slice_offset));
                continue;
            }
            let mut ins = Inspection::new(
                format,
                Arch::X86_64,
                Route::Darling,
                format!(
                    "Mach-O fat with x86_64 slice at offset {slice_offset}: route that slice to Darling"
                ),
            );
            ins.bits = 64;
            ins.raw_machine = Some(cputype);
            ins.slice_offset = Some(slice_offset);
            return ins;
        }
    }
    if let Some((cputype, slice_offset)) = i386_slice {
        let mut ins = Inspection::new(
            format,
            Arch::I386,
            Route::Darling,
            format!(
                "Mach-O fat with i386 slice at offset {slice_offset}: route that slice to Darling"
            ),
        );
        ins.bits = 32;
        ins.raw_machine = Some(cputype);
        ins.slice_offset = Some(slice_offset);
        return ins;
    }
    // e.g. arm64-only fat: vm-later/wrong-arch, denied now (§4 rule 5).
    let mut ins = Inspection::new(
        format,
        first_arch,
        Route::VmLater,
        format!(
            "Mach-O fat with {nfat} slice(s), none x86_64/i386 (first is {first_arch}): denied now, VM route is later work"
        ),
    );
    ins.bits = if first_arch == Arch::Aarch64 {
        64
    } else {
        ins.bits
    };
    ins
}

/// Inspect a header (or whole file) and decide its route, by magic
/// only: with no filename there is no `.com` assertion, so this
/// never emits [`Format::Com`]. Never panics on arbitrary input;
/// anything unrecognised or truncated is `Route::Deny`.
pub fn inspect_bytes(b: &[u8]) -> Inspection {
    let mut ins = inspect_inner(b);
    ins.file_size = b.len() as u64;
    ins
}

/// True iff the basename of `name` carries a `.com` extension
/// (case-insensitive) with a non-empty stem: `game.com` and
/// `GAME.COM` yes; `.com`, `game.com.exe`, and a `.com` directory
/// component (`game.com/save`) no.
fn has_com_extension(name: &str) -> bool {
    let base = name.rsplit('/').next().unwrap_or("");
    match base.rfind('.') {
        Some(i) => i > 0 && base[i + 1..].eq_ignore_ascii_case("com"),
        None => false,
    }
}

/// True iff `b` starts with a magic this sniffer recognises, even
/// one too short to route on (a bare 2-byte `MZ`). Such bytes are
/// never reinterpreted as `.COM`: magic wins over the extension,
/// and a malformed known-magic header still denies.
fn known_magic_matched(b: &[u8]) -> bool {
    if b.starts_with(b"MZ") {
        return true;
    }
    matches!(
        b.get(..4),
        Some(
            [0x7f, b'E', b'L', b'F']
                | [0xcf, 0xfa, 0xed, 0xfe]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xfe, 0xed, 0xfa, 0xce]
                | [0xca, 0xfe, 0xba, 0xbe]
                | [0xbe, 0xba, 0xfe, 0xca]
                | [0xca, 0xfe, 0xba, 0xbf]
                | [0xbf, 0xba, 0xfe, 0xca]
        )
    )
}

/// Inspect a named file: magic first, exactly as [`inspect_bytes`],
/// plus the one accepted extension rule (AI-SPEC §8, the maintainers).
/// Iff no known magic matched, `file_name` ends in `.com`
/// (case-insensitive), and `file_size` is 1..=[`COM_MAX_SIZE`],
/// the sniffer emits `com`/`none`/16 and routes `dos` /
/// `dos-binary`, with [`FormatSource::Extension`] provenance. The
/// router core ([`route_descriptor`]) is unchanged and still never
/// sees a filename; guardian gating is likewise unchanged.
///
/// `file_size` is the real size of the file (the CLI takes it from
/// metadata); `b` may be a header window, since the size bound is
/// checked against `file_size`, not the window length. The bytes
/// of a `.COM` prove nothing — renamed text routes `dos` under
/// this rule, which is why the provenance flag, not the route, is
/// what downstream audit and guardian prompts must key on. An
/// empty or oversize `.com`, an extensionless unknown, and any
/// known-magic file (whatever it is named) keep their magic-only
/// verdict: unknown denies as `unknown-format`.
pub fn inspect_named(file_name: Option<&str>, b: &[u8], file_size: u64) -> Inspection {
    let mut ins = inspect_inner(b);
    ins.file_size = file_size;
    if ins.format != Format::Unknown || known_magic_matched(b) {
        return ins;
    }
    if !file_name.is_some_and(has_com_extension) {
        return ins;
    }
    if !(1..=COM_MAX_SIZE).contains(&file_size) {
        ins.reason = format!(
            "unrecognised magic; .com extension not accepted at size {file_size} \
             (a .COM image is 1..={COM_MAX_SIZE} bytes); refusing to route"
        );
        return ins;
    }
    let mut com = Inspection::new(
        Format::Com,
        Arch::None,
        Route::Dos,
        "DOS .COM asserted from .com filename extension (no magic exists; \
         bytes not verified as code): route to DOS emulator",
    );
    com.format_source = FormatSource::Extension;
    com.file_size = file_size;
    com
}

/// Reconcile a sniffed verdict with the pure descriptor router.
///
/// The header fields can disagree with each other: an ELF32 class
/// claiming `e_machine` x86_64, a PE32+ optional header on an i386
/// COFF machine, a Mach-O32 magic with an x86_64 cputype, a fat64
/// table whose only slice is 32-bit `arm`, and so on. Each field
/// alone would route (or `vm-later`), but the resulting
/// `spec_format`/`spec_arch`/`bits` descriptor is incoherent and
/// [`route_descriptor`] denies it as `unsupported-arch` — so a
/// routable sniffed verdict would not reproduce from its own
/// descriptor, and downstream consumers re-deriving the route
/// (desktop planning, guardian gating) would contradict the
/// sniffer. A lying header therefore denies here too, keeping its
/// parsed format/arch/bits/raw machine for diagnosis.
///
/// `pe-other` is the one format whose width the header does not
/// state (optional-header magic neither PE32 nor PE32+): per the
/// descriptor contract the arch alone carries its bits, so they
/// are derived from the arch before the coherence check instead
/// of staying 0 (which no known format/arch may carry).
fn cohere_inspection(mut ins: Inspection) -> Inspection {
    if ins.format == Format::PeOther {
        ins.bits = match ins.arch {
            Arch::X86_64 | Arch::Aarch64 => 64,
            Arch::I386 | Arch::Arm => 32,
            _ => 0,
        };
    }
    if ins.route != Route::Deny {
        let descriptor = route_descriptor(ins.format.spec_str(), ins.arch.spec_str(), ins.bits);
        if descriptor.route != ins.route {
            ins.reason = format!(
                "incoherent header: {} {} at {} bits does not cohere \
                 (descriptor denies as unsupported-arch); refusing to route",
                ins.format, ins.arch, ins.bits
            );
            ins.route = Route::Deny;
            ins.reason_code = ReasonCode::UnsupportedArch;
            ins.slice_offset = None;
        }
    }
    ins
}

/// Inner inspection dispatch on the detected magic.
fn inspect_inner(b: &[u8]) -> Inspection {
    cohere_inspection(inspect_magic(b))
}

/// Detect format from magic bytes and inspect accordingly.
fn inspect_magic(b: &[u8]) -> Inspection {
    if b.len() < 4 {
        // Too short for any magic we route. (A 2-byte "MZ" is not a
        // runnable DOS program either.)
        return Inspection::new(
            Format::Unknown,
            Arch::Unknown,
            Route::Deny,
            "file too short to identify; refusing to route",
        );
    }
    let magic = [b[0], b[1], b[2], b[3]];
    match magic {
        [0x7f, b'E', b'L', b'F'] => inspect_elf(b),
        // Mach-O thin: byte order in file tells endianness of the header.
        [0xcf, 0xfa, 0xed, 0xfe] => inspect_macho_thin(b, true, false),
        [0xfe, 0xed, 0xfa, 0xcf] => inspect_macho_thin(b, true, true),
        [0xce, 0xfa, 0xed, 0xfe] => inspect_macho_thin(b, false, false),
        [0xfe, 0xed, 0xfa, 0xce] => inspect_macho_thin(b, false, true),
        // Mach-O fat / fat64.
        [0xca, 0xfe, 0xba, 0xbe] => inspect_macho_fat(b, false, true),
        [0xbe, 0xba, 0xfe, 0xca] => inspect_macho_fat(b, false, false),
        [0xca, 0xfe, 0xba, 0xbf] => inspect_macho_fat(b, true, true),
        [0xbf, 0xba, 0xfe, 0xca] => inspect_macho_fat(b, true, false),
        _ if magic[0] == b'M' && magic[1] == b'Z' => inspect_mz(b),
        _ => Inspection::new(
            Format::Unknown,
            Arch::Unknown,
            Route::Deny,
            "unrecognised magic; refusing to route",
        ),
    }
}
