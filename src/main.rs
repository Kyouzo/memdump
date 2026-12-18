//! `memdump` CLI: dump a live process module to a mapped, import-rebuilt PE.

use std::path::PathBuf;
use std::process::ExitCode;

use pe_memdump::errors::{DumpError, Result};
use pe_memdump::verify::verify_image;
use pe_memdump::{DumpOptions, default_output_path, dump_process, parse_u64, sys, write_output};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
memdump - dump a live Windows process module to a reconstructed PE

USAGE:
    memdump --pid <pid> [options]
    memdump --name <process.exe> [options]
    memdump --list
    memdump --verify <file>

TARGET:
    --pid <n>                 Process ID to dump
    --name <name>             Process name to find (case-insensitive, .exe optional)
    --module <name|path>      Module to dump (default: main executable)

OUTPUT:
    --out <path>              Output file (default: <module>_<pid>_dump.exe)
    --force                   Overwrite an existing output file
    --oep <rva|va>            Override AddressOfEntryPoint (hex 0x..., decimal, or bare hex)
    --template <file>         Use headers from this on-disk PE (for wiped/corrupt headers)

REBUILD:
    --scan-imports            Scan data sections for descriptor chains if the import
                              directory is missing (default: on; use --no-scan-imports to disable)
    --no-scan-imports         Disable descriptor scanning
    --iat-scan                Force IAT autosearch even when descriptors were found
                              (autosearch always runs as a last resort when none were found)
    --auto-sections           Derive sections from memory page protections instead of headers
    --no-imports              Skip import reconstruction (Import Directory left untouched)
    --keep-characteristics    Keep original section characteristics instead of deriving
                              them from live page protections
    --verbose                 Print rebuild notes and import diagnostics

UTILITY:
    --list                    List running processes
    --verify <file>           Verify a dumped PE (mapped layout, sections, imports)
    -h, --help                Show this help
    -V, --version             Show version
";

enum Action {
    Dump(DumpOptions, Option<PathBuf>, bool),
    List,
    Verify(PathBuf),
    Help,
    Version,
}

#[derive(Default)]
struct RawCli {
    options: DumpOptions,
    out: Option<PathBuf>,
    force: bool,
    list: bool,
    verify: Option<PathBuf>,
    help: bool,
    version: bool,
}

fn parse_pid(text: &str) -> std::result::Result<u32, String> {
    parse_u64(text)
        .ok()
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| format!("invalid pid '{text}'"))
}

fn parse_cli() -> std::result::Result<Action, String> {
    let mut raw = RawCli::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |name: &str| -> std::result::Result<String, String> {
            args.next()
                .ok_or_else(|| format!("{name} requires a value"))
        };
        match arg.as_str() {
            "-h" | "--help" => raw.help = true,
            "-V" | "--version" => raw.version = true,
            "--list" => raw.list = true,
            "--verify" => {
                let path = value("--verify")?;
                raw.verify = Some(PathBuf::from(path));
            }
            "--pid" => {
                let text = value("--pid")?;
                raw.options.pid = Some(parse_pid(&text)?);
            }
            "--name" => raw.options.name = Some(value("--name")?),
            "--module" => raw.options.module = Some(value("--module")?),
            "--out" => raw.out = Some(PathBuf::from(value("--out")?)),
            "--oep" => {
                let text = value("--oep")?;
                raw.options.oep = Some(parse_u64(&text).map_err(|e| e.to_string())?);
            }
            "--template" => raw.options.template = Some(PathBuf::from(value("--template")?)),
            "--scan-imports" => raw.options.scan_imports = true,
            "--no-scan-imports" => raw.options.scan_imports = false,
            "--iat-scan" => raw.options.iat_scan = true,
            "--auto-sections" => raw.options.auto_sections = true,
            "--no-imports" => raw.options.no_imports = true,
            "--keep-characteristics" => raw.options.keep_characteristics = true,
            "--force" => raw.force = true,
            "--verbose" | "-v" => raw.options.verbose = true,
            other => return Err(format!("unknown argument '{other}' (try --help)")),
        }
    }

    if raw.help {
        return Ok(Action::Help);
    }
    if raw.version {
        return Ok(Action::Version);
    }
    if let Some(path) = raw.verify {
        return Ok(Action::Verify(path));
    }
    if raw.list {
        return Ok(Action::List);
    }
    if raw.options.pid.is_none() && raw.options.name.is_none() {
        return Err("one of --pid or --name is required (try --help)".into());
    }
    if raw.options.pid.is_some() && raw.options.name.is_some() {
        return Err("--pid and --name are mutually exclusive".into());
    }
    Ok(Action::Dump(raw.options, raw.out, raw.force))
}

fn print_list() {
    let mut processes = sys::list_processes();
    processes.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then(a.pid.cmp(&b.pid))
    });
    println!("{:>8}  NAME", "PID");
    for process in processes {
        println!("{:>8}  {}", process.pid, process.name);
    }
}

fn verify_file(path: &PathBuf) -> Result<bool> {
    let data = std::fs::read(path)?;
    let report = verify_image(&data)?;
    println!(
        "file:            {} ({} bytes)",
        path.display(),
        report.file_size
    );
    println!("SizeOfImage:     0x{:X}", report.size_of_image);
    println!("sections:        {}", report.sections);
    println!(
        "mapped layout:   {}",
        if report.mapped_layout {
            "yes (raw == RVA)"
        } else {
            "NO"
        }
    );
    println!(
        "imports:         {} module(s), {} function(s), {} unresolved name(s)",
        report.import_modules, report.import_functions, report.import_unresolved_names
    );
    if report.issues.is_empty() {
        println!("verify:          clean");
    } else {
        println!("verify:          {} issue(s)", report.issues.len());
        for issue in &report.issues {
            println!("  ! {issue}");
        }
    }
    Ok(report.is_clean())
}

fn print_dump_report(
    info: &pe_memdump::DumpInfo,
    output: &std::path::Path,
    out_len: usize,
    verbose: bool,
) {
    println!("module:          {} (pid {})", info.module_name, info.pid);
    println!("base:            0x{:X}", info.module_base);
    println!(
        "image:           {} ({} bytes, base 0x{:X})",
        info.kind.label(),
        info.image_size,
        info.module_base
    );
    println!(
        "entry point:     RVA 0x{:X} (VA 0x{:X})",
        info.entry_point,
        info.module_base.saturating_add(u64::from(info.entry_point))
    );
    println!("headers:         {}", info.header_source);
    println!(
        "sections:        {} -> {}{}",
        info.sections_before,
        info.sections_after,
        if info.derived_sections {
            " (derived)"
        } else {
            ""
        }
    );
    println!(
        "memory read:     {} bytes read, {} bytes zero-filled",
        info.read_bytes, info.skipped_bytes
    );
    if info.imports.added_section {
        println!(
            "imports:         {} function(s) across {} module(s)",
            info.imports.functions, info.imports.modules
        );
        println!(
            "                 .rimport RVA 0x{:X} size 0x{:X}; IAT dir RVA 0x{:X} size 0x{:X}",
            info.imports.section_rva,
            info.imports.section_size,
            info.imports.iat_dir_rva,
            info.imports.iat_dir_size
        );
        println!(
            "                 IAT: {} module(s) patched in place, {} new IAT; unresolved {}",
            info.imports.in_place_modules, info.imports.new_iat_modules, info.imports.unresolved
        );
    } else {
        println!("imports:         none rebuilt");
    }
    if info.verify.issues.is_empty() {
        println!("verify:          clean");
    } else {
        println!("verify:          {} issue(s)", info.verify.issues.len());
        for issue in &info.verify.issues {
            println!("  ! {issue}");
        }
    }
    println!("output:          {} ({} bytes)", output.display(), out_len);
    if verbose {
        println!("notes:");
        for note in &info.notes {
            println!("  - {note}");
        }
    } else if !info.notes.is_empty() {
        println!(
            "notes:           {} (pass --verbose to show)",
            info.notes.len()
        );
    }
}

fn run() -> std::result::Result<bool, CliError> {
    match parse_cli().map_err(CliError::Usage)? {
        Action::Help => {
            print!("{USAGE}");
            Ok(true)
        }
        Action::Version => {
            println!("memdump {VERSION}");
            Ok(true)
        }
        Action::List => {
            print_list();
            Ok(true)
        }
        Action::Verify(path) => verify_file(&path).map_err(CliError::Run),
        Action::Dump(options, out, force) => {
            let verbose = options.verbose;
            let (data, info) = dump_process(&options).map_err(CliError::Run)?;
            let output = out.unwrap_or_else(|| default_output_path(info.pid, &info.module_name));
            write_output(&output, &data, force).map_err(CliError::Run)?;
            print_dump_report(&info, &output, data.len(), verbose);
            Ok(info.verify.is_clean())
        }
    }
}

enum CliError {
    Usage(String),
    Run(DumpError),
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(CliError::Usage(message)) => {
            eprintln!("memdump: {message}");
            ExitCode::from(2)
        }
        Err(CliError::Run(error)) => {
            eprintln!("memdump: error: {error}");
            ExitCode::from(1)
        }
    }
}
