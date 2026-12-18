//! Dump a live Windows process image into a reconstructed, analysis-ready PE.
//!
//! The output is a *mapped layout* PE: every section has
//! `PointerToRawData == VirtualAddress`, headers and alignment are rebuilt,
//! and the import directory is reconstructed in an appended `.rimport`
//! section. That lets disassemblers (IDA, Ghidra, Binary Ninja) load the dump
//! without destroyed-import errors.

pub mod errors;
pub mod image;
pub mod imports;
pub mod pe;
pub mod rebuild;
pub mod sys;
pub mod verify;

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use errors::{DumpError, Result};
use image::{
    HeaderImage, load_template, parse_candidate, read_header_probe, read_image, template_copy_len,
};
use imports::{ImportOptions, ImportStats, rebuild_imports};
use pe::{PeInfo, PeKind};
use rebuild::rebuild_sections;
use sys::ModuleInfo;
use verify::{VerifyReport, verify_image};

#[derive(Debug, Clone)]
pub struct DumpOptions {
    pub pid: Option<u32>,
    pub name: Option<String>,
    pub module: Option<String>,
    pub template: Option<PathBuf>,
    pub oep: Option<u64>,
    pub scan_imports: bool,
    pub iat_scan: bool,
    pub auto_sections: bool,
    pub no_imports: bool,
    pub keep_characteristics: bool,
    pub verbose: bool,
}

impl Default for DumpOptions {
    fn default() -> Self {
        Self {
            pid: None,
            name: None,
            module: None,
            template: None,
            oep: None,
            scan_imports: true,
            iat_scan: false,
            auto_sections: false,
            no_imports: false,
            keep_characteristics: false,
            verbose: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DumpInfo {
    pub pid: u32,
    pub module_name: String,
    pub module_path: String,
    pub module_base: u64,
    pub image_size: usize,
    pub kind: PeKind,
    pub entry_point: u32,
    pub header_source: String,
    pub sections_before: usize,
    pub sections_after: usize,
    pub derived_sections: bool,
    pub read_bytes: usize,
    pub skipped_bytes: usize,
    pub imports: ImportStats,
    pub notes: Vec<String>,
    pub verify: VerifyReport,
}

/// Parses `0x`-prefixed hex, decimal digits, or bare hex addresses like `7FF612340000`.
pub fn parse_u64(text: &str) -> Result<u64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(DumpError::InvalidArgs("empty number".into()));
    }
    let (radix, digits) = if let Some(rest) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        (16, rest)
    } else if trimmed.chars().all(|c| c.is_ascii_digit()) {
        (10, trimmed)
    } else {
        (16, trimmed)
    };
    u64::from_str_radix(digits, radix)
        .map_err(|_| DumpError::InvalidArgs(format!("invalid number '{text}'")))
}

/// Resolves `--name` to a PID. Tries the exact name first, then `name.exe`.
pub fn resolve_pid(pid: Option<u32>, name: Option<&str>) -> Result<u32> {
    if let Some(pid) = pid {
        return Ok(pid);
    }
    let Some(name) = name else {
        return Err(DumpError::InvalidArgs(
            "one of --pid or --name is required".into(),
        ));
    };
    if let Some(found) = sys::find_pid_by_name(name) {
        return Ok(found);
    }
    if !name.to_ascii_lowercase().ends_with(".exe")
        && let Some(found) = sys::find_pid_by_name(&format!("{name}.exe"))
    {
        return Ok(found);
    }
    Err(DumpError::NoProcess(format!(
        "no process named '{name}' (try --list)"
    )))
}

fn select_module(modules: &[ModuleInfo], spec: Option<&str>) -> Result<ModuleInfo> {
    let Some(spec) = spec else {
        return modules
            .first()
            .cloned()
            .ok_or_else(|| DumpError::NoModule("target has no loaded modules".into()));
    };
    let wanted_file = spec.rsplit(['\\', '/']).next().unwrap_or(spec);
    modules
        .iter()
        .find(|m| {
            m.name.eq_ignore_ascii_case(spec)
                || m.path.eq_ignore_ascii_case(spec)
                || m.name.eq_ignore_ascii_case(wanted_file)
                || m.path.eq_ignore_ascii_case(wanted_file)
        })
        .cloned()
        .ok_or_else(|| DumpError::NoModule(format!("module '{spec}' is not loaded in the target")))
}

fn acquire_header(
    process: &sys::OwnedHandle,
    target: &ModuleInfo,
    options: &DumpOptions,
    notes: &mut Vec<String>,
) -> Result<(Vec<u8>, HeaderImage, String)> {
    let probe = read_header_probe(process, target.base);
    let memory_header = probe
        .as_ref()
        .and_then(|bytes| parse_candidate(bytes, "memory").map(|info| (bytes.clone(), info)));

    if let Some(template_path) = &options.template {
        let template = load_template(template_path)?;
        notes.push(format!(
            "using header template {} ({} bytes of headers)",
            template_path.display(),
            template.bytes.len()
        ));
        return Ok((probe.unwrap_or_default(), template, "template".into()));
    }

    if let Some((bytes, info)) = memory_header {
        let kind = info.kind.label();
        notes.push(format!("in-memory headers valid ({kind})"));
        return Ok((
            bytes,
            HeaderImage {
                bytes: Vec::new(),
                info,
            },
            "memory".into(),
        ));
    }

    let disk_path = Path::new(&target.path);
    if !target.path.is_empty() {
        match load_template(disk_path) {
            Ok(template) => {
                notes.push(format!(
                    "in-memory headers unusable; using on-disk headers from {}",
                    disk_path.display()
                ));
                return Ok((probe.unwrap_or_default(), template, "disk".into()));
            }
            Err(error) => {
                notes.push(format!(
                    "on-disk header template unavailable ({}): {error}",
                    disk_path.display()
                ));
            }
        }
    }

    Err(DumpError::InvalidPe(
        "in-memory headers are unusable and no header template is available (pass --template <matching exe>)".into(),
    ))
}

fn copy_header(buf: &mut [u8], source: &[u8]) {
    let len = source.len().min(buf.len());
    buf[..len].copy_from_slice(&source[..len]);
}

/// Dumps the selected module of a live process. Returns the rebuilt PE bytes
/// and a report of everything that was done.
pub fn dump_process(options: &DumpOptions) -> Result<(Vec<u8>, DumpInfo)> {
    let pid = resolve_pid(options.pid, options.name.as_deref())?;
    let _ = sys::enable_debug_privilege();
    let process = sys::open_process(pid).map_err(|code| DumpError::Win32 {
        call: "OpenProcess",
        code,
    })?;
    let modules = sys::list_modules(pid).map_err(|code| DumpError::Win32 {
        call: "CreateToolhelp32Snapshot(modules)",
        code,
    })?;
    let target = select_module(&modules, options.module.as_deref())?;

    let mut notes: Vec<String> = Vec::new();
    let (probe, header, header_source) = acquire_header(&process, &target, options, &mut notes)?;
    let mut image_size = header.info.size_of_image as usize;

    // With a template, trust the template's SizeOfImage unless the live module
    // region is larger (runtime growth is rare but possible).
    if header_source != "memory" {
        let live_size = target.size;
        if live_size > image_size && live_size <= image::MAX_IMAGE_SIZE {
            notes.push(format!(
                "module region 0x{live_size:X} is larger than header SizeOfImage 0x{image_size:X}; using module region size"
            ));
            image_size = live_size;
        }
    }

    let memory = read_image(&process, target.base, image_size)?;
    let mut buf = memory.bytes;
    notes.extend(memory.notes);

    let template_info = header.info;
    if header_source == "memory" {
        copy_header(&mut buf, &probe);
    } else {
        let copy_len = template_copy_len(&template_info, header.bytes.len());
        if copy_len < template_info.header_end() {
            return Err(DumpError::InvalidPe(
                "template header bytes are truncated".into(),
            ));
        }
        copy_header(&mut buf, &header.bytes[..copy_len]);
        notes.push(format!(
            "template header copied ({} bytes); SizeOfImage=0x{:X}",
            copy_len, template_info.size_of_image
        ));
    }

    let rebuilt = rebuild_sections(
        &mut buf,
        &memory.page_prot,
        options.auto_sections,
        options.keep_characteristics,
        &mut notes,
    )?;
    notes.extend(rebuilt.notes.clone());
    if rebuilt.derived || rebuilt.after != rebuilt.before {
        notes.push(format!(
            "sections: {} -> {}{}",
            rebuilt.before,
            rebuilt.after,
            if rebuilt.derived {
                " (derived from page protections)"
            } else {
                ""
            }
        ));
    }

    let import_stats = if options.no_imports {
        notes.push("import reconstruction skipped (--no-imports)".into());
        ImportStats::default()
    } else {
        let import_options = ImportOptions {
            scan_imports: options.scan_imports,
            iat_scan: options.iat_scan,
        };
        rebuild_imports(
            &mut buf,
            &process,
            &modules,
            target.base,
            image_size,
            &import_options,
            &mut notes,
        )?
    };

    if let Some(oep) = options.oep {
        let end = target.base.saturating_add(image_size as u64);
        let rva = if oep >= target.base && oep < end {
            oep - target.base
        } else if oep < image_size as u64 {
            oep
        } else {
            return Err(DumpError::InvalidArgs(format!(
                "--oep 0x{oep:X} is outside the module (base 0x{:X}, size 0x{image_size:X})",
                target.base
            )));
        };
        let info = PeInfo::parse(&buf)?;
        if !info.set_entry_point(&mut buf, rva as u32) {
            return Err(DumpError::InvalidPe("cannot write entry point".into()));
        }
        notes.push(format!("entry point overridden to RVA 0x{rva:X}"));
    }

    let final_info = PeInfo::parse(&buf)?;
    let verify = verify_image(&buf)?;
    let info = DumpInfo {
        pid,
        module_name: target.name.clone(),
        module_path: target.path.clone(),
        module_base: target.base,
        image_size: buf.len(),
        kind: final_info.kind,
        entry_point: final_info.address_of_entry_point,
        header_source,
        sections_before: rebuilt.before,
        sections_after: final_info.number_of_sections,
        derived_sections: rebuilt.derived,
        read_bytes: memory.read_bytes,
        skipped_bytes: memory.skipped_bytes,
        imports: import_stats,
        notes,
        verify,
    };
    Ok((buf, info))
}

/// Default output name: `<module-stem>_<pid>_dump.exe` in the current directory.
pub fn default_output_path(pid: u32, module_name: &str) -> PathBuf {
    let file = module_name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(module_name);
    let stem = file
        .strip_suffix(".exe")
        .or_else(|| file.strip_suffix(".EXE"))
        .or_else(|| file.strip_suffix(".dll"))
        .or_else(|| file.strip_suffix(".DLL"))
        .unwrap_or(file);
    let stem = if stem.is_empty() { "dump" } else { stem };
    PathBuf::from(format!("{stem}_{pid}_dump.exe"))
}

/// Writes the dump, refusing to overwrite by default.
pub fn write_output(path: &Path, data: &[u8], force: bool) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(DumpError::OutputExists(path.to_path_buf()));
        }
        Err(error) => return Err(DumpError::Io(error)),
    };
    file.write_all(data)?;
    file.flush()?;
    Ok(())
}
