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
`mach-o` + `arm64` -> `vm-later`, `amd64` -> `x86_64`). A `.COM`
has no magic, so the byte sniffer never guesses one; `com` is a
descriptor-only format, and the filename extension is never
consulted — unknown bytes named `*.com` deny. Extension-hint
routing for `.COM` is a written proposal only, not implemented:
see `docs/com-extension-proposal.md`.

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
alone carries their bits. The byte sniffer is unaffected: it
derives bits from the header it parsed.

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
  extension-never-routes at the CLI.

## Usage

```sh
cargo build
./target/debug/universal-router inspect <file>
./target/debug/universal-router inspect <file> --json
```

Example `--json` output:

```json
{"path":"game.exe","format":"pe32+","arch":"x86_64","spec_format":"pe","spec_arch":"x86_64","bits":64,"route":"wine","routable":true,"reason_code":"windows-pe","reason":"Windows PE x86_64: route to Wine (API translation)","file_size":123456,"raw_machine":34404,"raw_machine_hex":"0x8664","slice_offset":null}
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

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
