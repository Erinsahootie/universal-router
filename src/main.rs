//! `universal-router inspect <file> [--json]`
//! `universal-router desktop-entry <file> [--json]` (dry-run plan only)
//!
//! Exit codes: 0 = routable (native/wine/darling/dos) / entry planned,
//! 3 = recognised-but-not-routable or unknown (deny / vm-later) /
//! entry refused, 1 = usage or I/O error.
//! Headless: the JSON report and desktop-entry plan are consumed by
//! the launcher and surfaced in the desktop UI.

use std::env;
use std::fs::File;
use std::io::Read;
use std::process::ExitCode;

use universal_router::{
    inspect_named, plan_desktop_entry_with_format_source, route_descriptor, DesktopEntryOutcome,
    Inspection,
};

/// Headers live at the front of the file (PE `e_lfanew` included, in
/// practice). Read a bounded window instead of slurping whole binaries;
/// the reported `file_size` still comes from metadata.
const HEADER_WINDOW: u64 = 4 * 1024 * 1024;

const USAGE: &str = "\
universal-router — detect executable format/arch and decide its route
  ELF64 x86-64 -> native | PE -> wine | Mach-O x86_64 -> darling | DOS MZ -> dos
  no known magic + .com name + 1..=65280 bytes -> dos (format_source: extension)
  unknown / wrong-arch -> deny / vm-later

USAGE:
    universal-router inspect <file> [--json]
    universal-router desktop-entry <file> [--json]   dry-run: plan a
        per-binary .desktop entry content, write nothing
        (shared handler/mimeapps files are the installer's)
    universal-router --help
    universal-router --version

EXIT CODES:
    0  routable (native, wine, darling, dos) / desktop entry planned
    3  not routable (deny, vm-later) / desktop entry refused
    1  usage or I/O error";

/// CLI entry point: parse arguments, dispatch, set the exit code. Headless; output is consumed by the launcher and GUI.
fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--help" | "-h" | "help") => {
            println!("{USAGE}");
            ExitCode::from(0)
        }
        Some("--version" | "-V") => {
            println!("universal-router {}", env!("CARGO_PKG_VERSION"));
            ExitCode::from(0)
        }
        Some("inspect") => inspect_cmd(&args[1..]),
        Some("desktop-entry") => desktop_entry_cmd(&args[1..]),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(1)
        }
    }
}

/// Parse `<file> [--json]`; on error print usage and return None.
fn parse_file_args<'a>(cmd: &str, args: &'a [String]) -> Option<(&'a str, bool)> {
    let mut json = false;
    let mut path: Option<&str> = None;
    for a in args {
        match a.as_str() {
            "--json" => json = true,
            s if s.starts_with('-') => {
                eprintln!("universal-router: unknown flag {s}\n\n{USAGE}");
                return None;
            }
            s => {
                if path.is_some() {
                    eprintln!("universal-router: exactly one file expected\n\n{USAGE}");
                    return None;
                }
                path = Some(s);
            }
        }
    }
    match path {
        Some(p) => Some((p, json)),
        None => {
            eprintln!("universal-router: {cmd} needs a file\n\n{USAGE}");
            None
        }
    }
}

/// Read the header window of `path` and inspect it.
fn inspect_path(path: &str) -> Result<Inspection, ExitCode> {
    let mut file = File::open(path).map_err(|e| {
        eprintln!("universal-router: cannot open {path}: {e}");
        ExitCode::from(1)
    })?;
    let metadata_size = file.metadata().map(|m| m.len()).ok();
    let mut buf = Vec::new();
    file.by_ref()
        .take(HEADER_WINDOW)
        .read_to_end(&mut buf)
        .map_err(|e| {
            eprintln!("universal-router: cannot read {path}: {e}");
            ExitCode::from(1)
        })?;
    // Real size from metadata (the .com size bound checks it, not
    // the header-window length); window length only if metadata
    // was unavailable.
    let file_size = metadata_size.unwrap_or(buf.len() as u64);
    Ok(inspect_named(Some(path), &buf, file_size))
}

/// Run the `inspect` subcommand and print the report (JSON for the UI, or human text).
fn inspect_cmd(args: &[String]) -> ExitCode {
    let (path, json) = match parse_file_args("inspect", args) {
        Some(v) => v,
        None => return ExitCode::from(1),
    };
    let ins = match inspect_path(path) {
        Ok(ins) => ins,
        Err(code) => return code,
    };

    if json {
        println!("{}", ins.to_json(Some(path)));
    } else {
        println!("path:       {path}");
        println!("format:     {}", ins.format);
        println!("arch:       {}", ins.arch);
        println!(
            "spec:       {}/{}/{}",
            ins.format.spec_str(),
            ins.arch.spec_str(),
            ins.bits
        );
        println!("format_source: {}", ins.format_source);
        println!("route:      {}", ins.route);
        println!("routable:   {}", ins.is_routable());
        if let Some(m) = ins.raw_machine {
            println!("raw_machine: {m} (0x{m:x})");
        }
        if let Some(off) = ins.slice_offset {
            println!("slice_offset: {off}");
        }
        println!("file_size:  {}", ins.file_size);
        println!("reason:     {} ({})", ins.reason, ins.reason_code);
    }

    if ins.is_routable() {
        ExitCode::from(0)
    } else {
        ExitCode::from(3)
    }
}

/// Dry-run only: inspect, derive the §4 descriptor decision, and
/// print the desktop-entry plan (or refusal). Writes nothing; the
/// planned `Exec` invokes `universal-launcher --exec`.
fn desktop_entry_cmd(args: &[String]) -> ExitCode {
    let (path, json) = match parse_file_args("desktop-entry", args) {
        Some(v) => v,
        None => return ExitCode::from(1),
    };
    let ins = match inspect_path(path) {
        Ok(ins) => ins,
        Err(code) => return code,
    };
    // The plan is gated on the pure descriptor decision, so a
    // sniffed verdict the descriptor router would not reproduce
    // (e.g. pe-other with unknown bits) refuses instead of planning.
    let decision = route_descriptor(ins.format.spec_str(), ins.arch.spec_str(), ins.bits);
    // An Exec line must name the binary absolutely; absolutise a
    // relative CLI path against the cwd (no symlink resolution —
    // the plan names the path the user named).
    let abs_path;
    let plan_path = if path.starts_with('/') {
        path
    } else {
        match env::current_dir() {
            Ok(cwd) => {
                abs_path = format!("{}/{path}", cwd.display());
                &abs_path
            }
            Err(_) => path,
        }
    };
    let outcome = plan_desktop_entry_with_format_source(plan_path, &decision, ins.format_source);
    if json {
        println!("{}", outcome.to_json());
    } else {
        match &outcome {
            DesktopEntryOutcome::Planned(plan) => {
                println!("dry-run: nothing written");
                println!("route:      {} ({})", plan.route, plan.reason_code);
                for f in &plan.files {
                    println!("{}: {}", f.action, f.path);
                    print!("{}", f.contents);
                    println!("---");
                }
            }
            DesktopEntryOutcome::Refused { refusal, .. } => {
                println!("dry-run: nothing written");
                println!("refused:    {refusal}");
            }
        }
    }
    if outcome.is_planned() {
        ExitCode::from(0)
    } else {
        ExitCode::from(3)
    }
}
