# universal-router

One front door for foreign binaries on Debian Trixie x86_64 (amd64):
detect the executable format and architecture from its header, then
decide where it runs. **API translation first** — emulation/VM only
where translation cannot work, and that is a later round.

| Input | Route |
|---|---|
| ELF, `e_machine` = x86_64 (62) or i386 (3) | `native` |
| PE32+ (machine `0x8664`) | `wine` |
| PE32 (machine `0x14c`, i386) | `wine` (WoW64 / wine32) |
| Mach-O thin, x86_64 or i386 | `darling` |
| Mach-O fat / fat64 with an x86_64 (else i386) slice | `darling` (slice offset reported) |
| DOS MZ, no PE signature at `e_lfanew` | `dos` |
| No known magic, `*.com` name, 1..=65280 bytes | `dos` (extension-sourced, §8) |
| Recognised format, wrong architecture (incl. Mach-O arm64) | `vm-later` (denied now) |
| Unknown magic, malformed/truncated, or no architecture | `deny` |

Vocabulary is AI-SPEC.md §4 (`universal-specs`): descriptor
`format`/`arch`/`bits`, decision `route` + `reason_code`
(`native-elf`, `windows-pe`, `macos-macho`, `dos-binary`,
`unknown-format`, `wrong-arch`, `unsupported-arch`). Output keeps
detailed header names (`elf64`, `pe32+`, `mach-o-fat`, arch `i8086`
for DOS) and adds canonical `spec_format`/`spec_arch`/`bits`
(`elf`/`pe`/`macho`/`mz-dos`/`com`; `x86_64`/`i386`/`aarch64`/
`arm`/`other`/`none`). `route_descriptor(format, arch, bits)` is
the pure §4 router over descriptor strings and normalises the
guardian/engine aliases (`mz`/`com` + `i8086`/`i386` -> `dos`,
`mach-o` + `arm64` -> `vm-later`, `amd64` -> `x86_64`). The
router core never consults a filename. The one accepted
exception (AI-SPEC §8, the maintainers) is in the sniffer:
`inspect_named` may emit `com`/`none`/16 iff no known magic
matched, the extension is `.com` (case-insensitive), and the
size is 1..=65280 bytes, routing `dos`/`dos-binary`. A `.COM`
has no magic, so the bytes are not verified as code — renamed
text routes `dos` too, a documented risk guardian's §5 defaults
still gate. Provenance is explicit: inspection and desktop-plan
JSON carry `"format_source":"extension"` for such verdicts
(`"magic"` for header-proved formats, `"none"` for unknown,
`"descriptor"` for caller-asserted plans), and planned entries
carry `X-Universal-FormatSource`. Known magic always wins over
the extension, malformed known-magic headers still deny, and
empty/oversize `.com` files deny as `unknown-format`.
`inspect_bytes` (no filename) never emits `com`. Background:
`docs/com-extension-proposal.md`.

Descriptor `bits` must cohere with the arch, checked in
`route_descriptor` after unknown-format and before route/wrong-arch
(so `elf`/`aarch64`/32 denies, it is not `vm-later`): `x86_64` and
`aarch64` require 64, `i386` and `arm` require 32, DOS
(`mz-dos`/`com`) on `none`/`i386` requires 16, `other` allows 32
or 64 only, and a coherent `unknown` descriptor is `none`/0. Any
other bits, including 0 for a known format/arch, deny as
`unsupported-arch`. Widths implied by alias spellings must agree
too (`elf64`, `pe32+`, `mach-o32`, `i8086` -> 16, DOS formats ->
16); `mach-o-fat`/`mach-o-fat64` and `pe-other` imply no width
(slice-table width / unknown optional-header magic), so the arch
alone carries their bits. The byte sniffer derives bits from the
header it parsed (`pe-other` from its arch, per above) and then
reconciles with the descriptor router: header fields that
disagree on width (ELF32 class claiming x86_64, PE32+ magic on an
i386 machine, Mach-O32 magic with an x86_64 cputype, ...) deny as
`unsupported-arch` instead of routing, so a sniffed verdict
always reproduces from its own `spec_format`/`spec_arch`/`bits`
descriptor. The parsed format/arch/bits/raw machine are kept in
the output for diagnosis.

`qemu`/`wasm` are later engines (AI-SPEC §§4–6): no descriptor
naming them routes, a Wasm module header denies as
`unknown-format`, and `vm-later`/`deny` are never routable.

## Status

Round 1: detection + route decision only. Nothing is executed yet;
the `Inspection` decision struct is what later rounds will consume to
launch the native/Wine/Darling/DOS routes. Rocky/Torus desktop
integration is a separate lane and is not touched here.

- std-only Rust, zero dependencies.
- Detection is magic + header parse (ELF `e_machine`, PE COFF machine +
  optional-header magic, Mach-O `cputype`, fat slice table, MZ/`e_lfanew`).
- Every header read is bounds-checked: truncated or lying headers get
  `deny`, never a panic. Fat slice counts above 64 are treated as malformed.
- Tests use synthetic header fixtures only — no real binaries.
- `tests/conformance.rs` pins the cross-repo contract: the shipped
  `universal-specs` route vectors plus the §4 rules they do not yet
  cover (ELF/Mach-O i386, Mach-O arm64, `com`, wrong-arch and
  inconsistent descriptors), guardian alias vocabulary, the
  qemu/wasm never-routed rule, sniffed-vs-descriptor agreement, and
  the §8 `.com` extension rule at the CLI (boundaries and
  provenance in `tests/com_extension.rs`).

## Usage

```sh
cargo build
./target/debug/universal-router inspect <file>
./target/debug/universal-router inspect <file> --json
./target/debug/universal-router desktop-entry <file> [--json]  # dry-run
```

Example `--json` output:

```json
{"path":"game.exe","format":"pe32+","arch":"x86_64","spec_format":"pe","spec_arch":"x86_64","bits":64,"format_source":"magic","route":"wine","routable":true,"reason_code":"windows-pe","reason":"Windows PE x86_64: route to Wine (API translation)","file_size":123456,"raw_machine":34404,"raw_machine_hex":"0x8664","slice_offset":null}
```

Exit codes: `0` routable (`native`/`wine`/`darling`/`dos`),
`3` not routable (`deny`/`vm-later`), `1` usage or I/O error.

The CLI reads at most a 4 MiB header window; `file_size` in the output
is the real size from metadata.

## Library

```rust
let decision = universal_router::inspect_bytes(&bytes);
assert!(decision.is_routable()); // or check decision.route / .reason
```

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE).

## Desktop-entry planning (dry-run only)

`plan_desktop_entry(path, &decision)` (CLI: `desktop-entry`) plans —
never writes — the per-binary desktop-entry *content* for one
routable binary: a freedesktop entry at
`~/.local/share/applications/universal-<slug>-<path-hash>.desktop`
with the format's MIME type (`elf` -> `application/x-executable`,
`pe`/`mz-dos`/`com` -> `application/x-ms-dos-executable`, `macho`
-> `application/x-mach-binary`; canonical mapping
`mime_type_for_format`). The JSON plan lists exactly one file
(`would-write`), marked `"dry_run":true,"writes_performed":false,
"installable_as_is":true`. It emits **no** `mimeapps.list`
snippet: shared files and MIME defaults are the installer's (see
ownership table below) — a per-binary MIME default would hijack
the whole type for one app. `deny`/`vm-later` decisions, decisions
that do not reproduce from their own descriptor via
`route_descriptor`, and empty/relative/control-character paths
produce no entry and say why. `Exec` arguments are escaped per the
Desktop Entry spec; the filename extension is used only
cosmetically for the display name here — the §8 `.com` assertion
is the sniffer's and reaches a plan only as `format_source`
provenance. XDG
environment variables are not resolved — plan paths are the `~/...`
defaults for whoever eventually applies a plan.

**Launcher name settled (2026-12-30):** the launcher binary
is `universal-launcher`, the installer `universal-installer`.
Planned `Exec` lines invoke `universal-launcher --exec <binary>
-- %f` (the launcher's real argv contract; `%f` rides after `--`
as an app argument), plans carry `"launcher_name_decided":true`,
and entries carry `TryExec=universal-launcher`. `Icon=` is still
undecided and omitted.

## Desktop-entry ownership (router ⇄ installer, reconciled round 2)

One owner per file; no duplicated or contradictory generation.
Canonical spellings are identical in both crates (no shared crate
yet — changing one side means changing the other, tests pin them):
launcher `universal-launcher` (settled 2026-12-30;
installer `universal-installer`), shared
handler `universal.desktop`, foreign MIME types
`application/x-ms-dos-executable` (pe/mz-dos/com) +
`application/x-mach-binary` (macho). `elf` ->
`application/x-executable` appears only in a per-binary entry,
never in the shared handler/defaults, so native binaries keep
their system default.

| File / concern | Owner | Behaviour |
|---|---|---|
| `~/.local/share/applications/universal-<slug>-<hash>.desktop` (per binary/route) | **router** (content only) | Dry-run plan, writes nothing; never a MIME default |
| `~/.local/share/applications/universal.desktop` (single shared handler) | **installer** | Planned + written by `apply`; `Exec=universal-launcher --exec %f`, `TryExec=universal-launcher` |
| `~/.local/share/mime/packages/universal.xml` | **installer** | Planned + written by `apply`; mirrors router MIME mapping (foreign only) |
| `~/.config/mimeapps.list` defaults | **installer** | Data only (`mimeapps_defaults`, `applied:false`) + `xdg-mime default universal.desktop …` in `commands_not_run`; apply never writes/merges it, router emits no snippet |
| Shared dirs (applications, mime/packages, containers, prefixes, config) | **installer** | Planned + created by `apply` |
| Launcher name/argv | **settled 2026-12-30 (maintainers)** | `universal-launcher --exec <binary> -- %f` per-binary, `universal-launcher --exec %f` shared; plans `installable_as_is:true`, `TryExec=universal-launcher`; icon still undecided, `Icon=` omitted |

## Documentation

- Project documentation: see the `docs/` directory.
- [Style guide](docs/STYLE.md) — design, documentation, and code style for this project family.
