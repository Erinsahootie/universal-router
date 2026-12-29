//! `universal-router inspect <file> [--json]`
//!
//! Exit codes: 0 = routable (native/wine/darling/dos),
//! 3 = recognised-but-not-routable or unknown (deny / vm-later),
//! 1 = usage or I/O error.

use std::env;
use std::fs::File;
use std::io::Read;
use std::process::ExitCode;

use universal_router::inspect_bytes;

/// Headers live at the front of the file (PE `e_lfanew` included, in
/// practice). Read a bounded window instead of slurping whole binaries;
/// the reported `file_size` still comes from metadata.
const HEADER_WINDOW: u64 = 4 * 1024 * 1024;

const USAGE: &str = "\
universal-router — detect executable format/arch and decide its route
  ELF64 x86-64 -> native | PE -> wine | Mach-O x86_64 -> darling | DOS MZ -> dos
  unknown / wrong-arch -> deny / vm-later

USAGE:
    universal-router inspect <file> [--json]
    universal-router --help
    universal-router --version

EXIT CODES:
    0  routable (native, wine, darling, dos)
    3  not routable (deny, vm-later)
    1  usage or I/O error";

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
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(1)
        }
    }
}

fn inspect_cmd(args: &[String]) -> ExitCode {
    let mut json = false;
    let mut path: Option<&str> = None;
    for a in args {
        match a.as_str() {
            "--json" => json = true,
            s if s.starts_with('-') => {
                eprintln!("universal-router: unknown flag {s}\n\n{USAGE}");
                return ExitCode::from(1);
            }
            s => {
                if path.is_some() {
                    eprintln!("universal-router: exactly one file expected\n\n{USAGE}");
                    return ExitCode::from(1);
                }
                path = Some(s);
            }
        }
    }
    let path = match path {
        Some(p) => p,
        None => {
            eprintln!("universal-router: inspect needs a file\n\n{USAGE}");
            return ExitCode::from(1);
        }
    };

    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("universal-router: cannot open {path}: {e}");
            return ExitCode::from(1);
        }
    };
    let file_size = file.metadata().map(|m| m.len()).unwrap_or(0);
    let mut buf = Vec::new();
    if let Err(e) = file.by_ref().take(HEADER_WINDOW).read_to_end(&mut buf) {
        eprintln!("universal-router: cannot read {path}: {e}");
        return ExitCode::from(1);
    }

    let mut ins = inspect_bytes(&buf);
    ins.file_size = file_size;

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
