# Proposal only: `.COM` extension hint (NOT implemented)

Status: **proposal for a future spec round. Nothing in this document
is implemented.** `universal-router` never consults the filename
extension today (AI-SPEC §4, `universal-specs`): unknown bytes named
`game.com` route `deny` / `unknown-format`, and magic always wins
over a misleading extension. Pinned by
`tests/conformance.rs::filename_extension_never_routes`.

## Problem

A DOS `.COM` program has no magic number: it is a raw 16-bit x86
memory image loaded at offset `0x100`. The byte sniffer therefore
cannot distinguish one from arbitrary unknown bytes, and §4 rule 6
("never guesses an engine for unrecognized bytes") correctly denies
it. The descriptor router already accepts a caller-asserted
`com` / `none` / 16 descriptor and routes it `dos` / `dos-binary`;
what is missing is a sanctioned way for a caller to make that
assertion for a real file.

## Options

1. **Keep denying (status quo).** Safest, zero spec change. `.COM`
   files only run when some other component asserts the descriptor.
   Cost: double-clicking a `.COM` in a file manager does nothing.
2. **Extension as a hint plus explicit user confirmation
   (recommended, if Erin/the spec round wants `.COM` at all).**
   The extension never routes by itself; it only offers the user a
   "treat as DOS .COM?" prompt, and only for otherwise-unknown
   bytes. See guardrails below.
3. **Extension alone routes to `dos`. Rejected.** A renamed file
   would execute as DOS code on a filename's say-so; that is exactly
   the guessing §4 forbids, and it would silently override the
   deny-by-default posture for unknown bytes.

## Guardrails for option 2 (all required)

- **Spec first.** AI-SPEC §4 is amended in `universal-specs`
  ("router never consults extension" gains a narrow, named
  exception), conformance vectors land there, then code. No
  router-only change.
- **Magic wins, always.** The hint is considered only when sniffing
  yields `unknown` / `unknown-format`. ELF/PE/Mach-O/MZ bytes named
  `*.com` keep their sniffed route; malformed known-magic headers
  still deny and are never reinterpreted as `.COM`.
- **Exact suffix, case-insensitive:** filename ends in `.com` (not
  `.com.exe`, not a directory component). No other extension gets a
  hint under this proposal.
- **Plausible size:** non-empty and no larger than a `.COM` image
  can be (proposed cap 65,280 bytes; exact bound to confirm in the
  spec round). Oversize unknown files deny without a prompt.
- **Guardian asks, never allows silently.** The resulting
  `dos`/`com` request goes through guardian as an `ask` the first
  time per binary hash, with the prompt stating the format was
  asserted from the extension + user confirmation, not detected.
  Remembering is per hash, so a swapped file re-prompts.
- **Provenance in the plan.** The launch plan records
  `format_source: "extension-hint+user-confirm"` (vs `"magic"`), so
  audit logs never claim the bytes proved what they did not.
- **Descriptor unchanged.** Confirmation produces the existing
  `com` / `none` / 16 descriptor; `route_descriptor` and the §4
  route/reason vocabulary do not change.

## Decision needed

Erin / specs lane: adopt option 1 or 2, and if 2, the size cap and
prompt wording. Guardian lane: the `ask` verdict for
extension-asserted `com`. Until then: **do not implement**; unknown
bytes deny whatever they are named.
