//! Dry-run freedesktop desktop-entry planning (desktop-integration prep).
//!
//! OWNERSHIP (reconciled with universal-installer, round 2): the
//! router owns per-binary/per-route desktop-entry *content*
//! generation only. Given a binary path and its §4 route
//! [`Decision`], this module *plans* — but never writes — exactly
//! one file:
//!
//! - `~/.local/share/applications/universal-<slug>-<hash>.desktop`
//!   a freedesktop Desktop Entry whose `Exec` line invokes the
//!   Universal launcher for that binary.
//!
//! The installer owns placement/writing of every *shared* file:
//! the directories, the single shared handler
//! `universal.desktop`, `mime/packages/universal.xml`, and the
//! `mimeapps.list` default associations (which point at the shared
//! handler, never at a per-binary entry — a per-binary default
//! would hijack the whole MIME type for one app). This module
//! therefore emits no `mimeapps.list` snippet. The per-binary
//! filename can never collide with the shared handler name.
//! Canonical spellings both crates must keep identical (no shared
//! crate yet): [`LAUNCHER_PLACEHOLDER`], [`SHARED_HANDLER_FILE_NAME`],
//! and the MIME mapping in [`mime_type_for_format`] (the installer's
//! shared handler claims the foreign subset; `elf`'s
//! `application/x-executable` is deliberately excluded there so
//! native binaries keep their system default).
//!
//! Purity rules, same as the router itself: no filesystem writes, no
//! environment reads (XDG variables are *not* resolved — the `~/...`
//! paths in the plan are the XDG defaults, and honouring
//! `XDG_DATA_HOME`/`XDG_CONFIG_HOME` is left to whoever eventually
//! applies a plan), no policy, no execution. `deny`/`vm-later`
//! decisions produce no entry and say why; so do inconsistent
//! decisions and unusable paths.
//!
//! OPEN DECISION — launcher command name: no Universal launcher
//! binary name or argv contract is settled yet (AI-SPEC names none).
//! [`LAUNCHER_PLACEHOLDER`] is a clearly-marked placeholder, and the
//! assumed argv shape
//! `PLACEHOLDER --route <route> -- <binary> %f`
//! (`%f` expands to a file opened through the MIME association, and
//! to nothing when launched from a menu) is likewise provisional.
//! Both must be replaced by the real contract before any plan is
//! applied; plans carry `launcher_name_decided: false` in JSON so a
//! consumer cannot mistake the placeholder for a settled name.
//! Also undecided and therefore omitted from the entry: `Icon=`
//! and `TryExec=` (a `TryExec` naming the placeholder would hide
//! the entry until the real launcher exists).

use crate::{json_string, route_descriptor, Decision, FormatSource, Route};

/// Placeholder launcher command used in planned `Exec` lines.
///
/// OPEN DECISION: this name is *not* settled — it exists only so a
/// dry-run plan can show the shape of the entry. Do not install a
/// plan, or ship a binary under this name, on its authority.
pub const LAUNCHER_PLACEHOLDER: &str = "universal-launcher-PLACEHOLDER-UNDECIDED";

/// Basename of the single shared handler `.desktop` the installer
/// owns. Named here only so the non-collision is testable; the
/// router never generates its contents.
pub const SHARED_HANDLER_FILE_NAME: &str = "universal.desktop";

/// One file a plan *would* write or merge. Nothing is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedFile {
    /// Target path, `~/...` XDG-default form (env not resolved).
    pub path: String,
    /// Always `would-write`: the router plans only its own
    /// per-binary file. Shared-file merges (`mimeapps.list`) are
    /// the installer's, and never appear in a router plan.
    pub action: &'static str,
    /// Exact contents (or snippet) that would be written/merged.
    pub contents: String,
}

/// A complete dry-run plan for one routable binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopEntryPlan {
    pub binary_path: String,
    pub route: Route,
    pub reason_code: crate::ReasonCode,
    /// Provenance of the format verdict behind this plan
    /// (`magic` / `extension` / `descriptor`), carried into the
    /// plan JSON and the entry's `X-Universal-FormatSource` so an
    /// extension-asserted `.COM` plan never reads as detected.
    pub format_source: FormatSource,
    /// Basename of the planned `.desktop` file.
    pub desktop_file_name: String,
    /// Full text of the planned `.desktop` file.
    pub desktop_entry: String,
    /// MIME type for this format (entry's `MimeType=`); the
    /// installer mirrors this mapping in the shared handler.
    pub mime_type: &'static str,
    /// The one file applying this plan would touch.
    pub files: Vec<PlannedFile>,
}

/// Result of planning: a plan, or a refusal with the reason no
/// entry was produced. Refusals carry no files, ever.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesktopEntryOutcome {
    Planned(Box<DesktopEntryPlan>),
    Refused {
        binary_path: String,
        route: Route,
        reason_code: crate::ReasonCode,
        /// Provenance of the refused verdict, as on a plan.
        format_source: FormatSource,
        /// Why no entry was produced (stable, user-showable).
        refusal: String,
    },
}

impl DesktopEntryOutcome {
    pub fn is_planned(&self) -> bool {
        matches!(self, DesktopEntryOutcome::Planned(_))
    }

    /// Hand-rolled JSON (std-only), always marked dry-run.
    pub fn to_json(&self) -> String {
        match self {
            DesktopEntryOutcome::Planned(plan) => {
                let mut files = String::from("[");
                for (i, f) in plan.files.iter().enumerate() {
                    if i > 0 {
                        files.push(',');
                    }
                    files.push_str(&format!(
                        "{{\"path\":{},\"action\":{},\"contents\":{}}}",
                        json_string(&f.path),
                        json_string(f.action),
                        json_string(&f.contents),
                    ));
                }
                files.push(']');
                format!(
                    "{{\"dry_run\":true,\"writes_performed\":false,\"planned\":true,\
                     \"path\":{},\"route\":{},\"reason_code\":{},\"format_source\":{},\
                     \"launcher_placeholder\":{},\"launcher_name_decided\":false,\
                     \"installable_as_is\":false,\"xdg_env_resolved\":false,\"desktop_file_name\":{},\
                     \"desktop_entry\":{},\"mime_type\":{},\"files\":{}}}",
                    json_string(&plan.binary_path),
                    json_string(plan.route.as_str()),
                    json_string(plan.reason_code.as_str()),
                    json_string(plan.format_source.as_str()),
                    json_string(LAUNCHER_PLACEHOLDER),
                    json_string(&plan.desktop_file_name),
                    json_string(&plan.desktop_entry),
                    json_string(plan.mime_type),
                    files,
                )
            }
            DesktopEntryOutcome::Refused {
                binary_path,
                route,
                reason_code,
                format_source,
                refusal,
            } => format!(
                "{{\"dry_run\":true,\"writes_performed\":false,\"planned\":false,\
                 \"path\":{},\"route\":{},\"reason_code\":{},\"format_source\":{},\"refusal\":{},\"files\":[]}}",
                json_string(binary_path),
                json_string(route.as_str()),
                json_string(reason_code.as_str()),
                json_string(format_source.as_str()),
                json_string(refusal),
            ),
        }
    }
}

/// Escape a Desktop Entry *string* value (`Name=`, `Comment=`, ...):
/// backslash, newline, tab and carriage return get the spec's
/// `\s`-style escapes (`\\`, `\n`, `\t`, `\r`). `%` is literal in
/// string values — field-code doubling applies to `Exec` only.
pub fn escape_desktop_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

/// Escape one `Exec` argument per the Desktop Entry spec: a literal
/// `%` is doubled (`%%`, so it cannot be read as a field code), and
/// an argument containing a reserved character (space, quote,
/// backslash, `$`, backtick, shell punctuation, ...) is wrapped in
/// double quotes with `"`, `` ` ``, `$` and `\` backslash-escaped
/// inside them. Callers must reject control characters first —
/// they have no representation in an `Exec` line.
pub fn escape_exec_arg(arg: &str) -> String {
    const RESERVED: &[char] = &[
        ' ', '\t', '\n', '"', '\'', '\\', '>', '<', '~', '|', '&', ';', '$', '*', '?', '#', '(',
        ')', '`',
    ];
    let needs_quotes = arg.is_empty() || arg.chars().any(|c| RESERVED.contains(&c));
    let mut out = String::with_capacity(arg.len() + 2);
    if needs_quotes {
        out.push('"');
    }
    for c in arg.chars() {
        match c {
            // Field-code escape, inside or outside quotes.
            '%' => out.push_str("%%"),
            '"' | '`' | '$' | '\\' if needs_quotes => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    if needs_quotes {
        out.push('"');
    }
    out
}

/// Canonical MIME type for a routable spec format, for the
/// per-binary entry's `MimeType=`. The installer mirrors this
/// mapping for the foreign formats (`pe`/`mz-dos`/`com`/`macho`)
/// in the shared handler + `universal.xml`; `elf` is excluded
/// there on purpose (native default stays the system's).
pub fn mime_type_for_format(format: &str) -> Option<&'static str> {
    Some(match format {
        "elf" => "application/x-executable",
        "pe" | "mz-dos" | "com" => "application/x-ms-dos-executable",
        "macho" => "application/x-mach-binary",
        _ => return None,
    })
}

/// Display name from the basename. The extension is stripped for
/// display only — this module never routes on it (the §8 `.com`
/// assertion is the sniffer's, and arrives here only as
/// `format_source` provenance). Control characters are dropped so
/// the name can never break the entry's line structure.
fn display_name(binary_path: &str) -> String {
    let base = binary_path.rsplit('/').next().unwrap_or("");
    let stem = match base.rfind('.') {
        Some(i) if i > 0 => &base[..i],
        // Extension-only basename ("/opt/.exe"): no name to show.
        // A genuine dotfile ("/opt/.hidden") keeps its name.
        Some(0)
            if matches!(
                base[1..].to_ascii_lowercase().as_str(),
                "exe" | "com" | "elf" | "app" | "bin" | "run"
            ) =>
        {
            ""
        }
        _ => base,
    };
    let cleaned: String = stem.chars().filter(|c| !c.is_control()).collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        "Universal app".to_string()
    } else {
        cleaned.to_string()
    }
}

/// `universal-<slug>-<fnv1a32 of full path>.desktop`: the slug keeps
/// the file recognisable, the path hash keeps two same-named
/// binaries in different directories from colliding.
fn desktop_file_name(binary_path: &str, name: &str) -> String {
    let mut slug = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-');
    let slug = if slug.is_empty() { "app" } else { slug };
    let mut hash: u32 = 0x811c_9dc5;
    for b in binary_path.bytes() {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    format!("universal-{slug}-{hash:08x}.desktop")
}

fn refused(
    binary_path: &str,
    decision: &Decision,
    format_source: FormatSource,
    refusal: String,
) -> DesktopEntryOutcome {
    DesktopEntryOutcome::Refused {
        binary_path: binary_path.to_string(),
        route: decision.route,
        reason_code: decision.reason_code,
        format_source,
        refusal,
    }
}

/// Plan (never write) a per-binary desktop entry for
/// `binary_path` under its route `decision`.
///
/// Refuses, producing no entry and no files, when: the route is
/// `deny` or `vm-later`; the decision does not reproduce from its
/// own descriptor via [`route_descriptor`] (a forged or stale
/// routable verdict); or the path is empty, relative, ends in `/`,
/// or contains control characters (none of which an `Exec` line
/// can faithfully name). The filename extension is never consulted
/// here for routing — only, cosmetically, for the display name.
/// Provenance is recorded as [`FormatSource::Descriptor`]: the
/// caller asserted this decision and this crate inspected nothing.
/// Sniffed verdicts should use
/// [`plan_desktop_entry_with_format_source`] so a §8
/// extension-asserted `.COM` plan says so.
pub fn plan_desktop_entry(binary_path: &str, decision: &Decision) -> DesktopEntryOutcome {
    plan_desktop_entry_with_format_source(binary_path, decision, FormatSource::Descriptor)
}

/// [`plan_desktop_entry`] with explicit format provenance, for
/// callers that sniffed the file (the CLI passes
/// `Inspection::format_source`). The provenance is recorded in
/// the plan JSON and the entry's `X-Universal-FormatSource`; it
/// never changes the verdict — `deny`/`vm-later` refuse whatever
/// the source, and no source makes an unroutable route routable.
pub fn plan_desktop_entry_with_format_source(
    binary_path: &str,
    decision: &Decision,
    format_source: FormatSource,
) -> DesktopEntryOutcome {
    if !decision.route.is_routable() {
        return refused(
            binary_path,
            decision,
            format_source,
            format!(
                "route {} ({}) is not routable: no desktop entry planned",
                decision.route, decision.reason_code
            ),
        );
    }
    // A routable verdict must be one the §4 router itself would
    // give for this descriptor; anything else is forged or stale.
    if route_descriptor(decision.format, decision.arch, decision.bits) != *decision {
        return refused(
            binary_path,
            decision,
            format_source,
            format!(
                "decision {}/{}/{} -> {} ({}) does not reproduce from its descriptor: \
                 no desktop entry planned",
                decision.format, decision.arch, decision.bits, decision.route, decision.reason_code
            ),
        );
    }
    if binary_path.is_empty()
        || !binary_path.starts_with('/')
        || binary_path.ends_with('/')
        || binary_path.chars().any(|c| c.is_control())
    {
        return refused(
            binary_path,
            decision,
            format_source,
            "binary path must be absolute, name a file, and contain no control \
             characters: no desktop entry planned"
                .to_string(),
        );
    }
    let mime = match mime_type_for_format(decision.format) {
        Some(m) => m,
        // Unreachable after the reproduce-check (routable formats
        // are elf/pe/macho/mz-dos/com), but refuse rather than guess.
        None => {
            return refused(
                binary_path,
                decision,
                format_source,
                format!(
                    "no MIME type known for format {}: no desktop entry planned",
                    decision.format
                ),
            )
        }
    };

    let name = display_name(binary_path);
    let file_name = desktop_file_name(binary_path, &name);
    // Assumed launcher argv (OPEN DECISION, see module docs):
    // PLACEHOLDER --route <route> -- <binary> %f
    let exec = format!(
        "{} --route {} -- {} %f",
        LAUNCHER_PLACEHOLDER,
        decision.route.as_str(),
        escape_exec_arg(binary_path)
    );
    let desktop_entry = format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name={}\n\
         Comment={}\n\
         Exec={}\n\
         Terminal=false\n\
         Categories=Utility;\n\
         MimeType={};\n\
         X-Universal-Route={}\n\
         X-Universal-ReasonCode={}\n\
         X-Universal-Format={}\n\
         X-Universal-FormatSource={}\n",
        escape_desktop_string(&name),
        escape_desktop_string(&format!(
            "Run via Universal ({} route, placeholder launcher)",
            decision.route
        )),
        exec,
        mime,
        decision.route,
        decision.reason_code,
        decision.format,
        format_source,
    );
    // Exactly one planned file: shared files and mimeapps defaults
    // are the installer's (see module docs), never the router's.
    let files = vec![PlannedFile {
        path: format!("~/.local/share/applications/{file_name}"),
        action: "would-write",
        contents: desktop_entry.clone(),
    }];
    DesktopEntryOutcome::Planned(Box::new(DesktopEntryPlan {
        binary_path: binary_path.to_string(),
        route: decision.route,
        reason_code: decision.reason_code,
        format_source,
        desktop_file_name: file_name,
        desktop_entry,
        mime_type: mime,
        files,
    }))
}
