//! Import directory reconstruction.
//!
//! Collects import descriptors from the memory import directory, from data
//! section scans and (optionally) from IAT autosearch, rebuilds a fresh
//! `.rimport` section with descriptors, hint/name entries and INT/IAT arrays,
//! and patches the original IAT in place when it is safe to do so.

use std::collections::{HashMap, HashSet};

use crate::errors::{DumpError, Result};
use crate::image::MAX_IMAGE_SIZE;
use crate::pe::{
    self, DIR_IAT, DIR_IMPORT, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE, PeInfo, PeKind, SECTION_HEADER_SIZE, align_up,
    is_power_of_two_in, read_u16, read_u32, read_u64, write_u16, write_u32, write_u64,
};
use crate::sys::{self, ModuleInfo, OwnedHandle};

pub const IMPORT_SECTION_NAME: &[u8; 8] = b".rimport";
pub const IMPORT_SECTION_CHARACTERISTICS: u32 =
    IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;

const MAX_DESCRIPTORS: usize = 256;
const MAX_THUNKS_PER_MODULE: usize = 65_536;
const MAX_NAME_LEN: usize = 512;
const MAX_MODULES: usize = 4096;
const MAX_EXPORT_FUNCTIONS: usize = 65_536;
const MAX_EXPORT_NAMES: usize = 65_536;
const MAX_REMOTE_READ: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ImportOptions {
    /// Scan non-executable sections for descriptor chains when the import
    /// directory is missing or unusable. Default on.
    pub scan_imports: bool,
    /// Force IAT autosearch (it always runs as a last resort when no
    /// descriptors were recovered).
    pub iat_scan: bool,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            scan_imports: true,
            iat_scan: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ImportStats {
    pub modules: usize,
    pub functions: usize,
    pub unresolved: usize,
    pub from_header_dir: bool,
    pub from_scan: bool,
    pub from_iat_scan: bool,
    pub in_place_modules: usize,
    pub new_iat_modules: usize,
    pub added_section: bool,
    pub section_rva: u32,
    pub section_size: u32,
    pub import_dir_rva: u32,
    pub import_dir_size: u32,
    pub iat_dir_rva: u32,
    pub iat_dir_size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Thunk {
    ByName { hint: u16, name: String },
    Ordinal(u16),
    Unknown(u64),
}

struct ImportModule {
    dll_name: String,
    entries: Vec<Thunk>,
    iat_candidate: Option<u32>,
}

impl ImportModule {
    fn unresolved(&self) -> usize {
        self.entries
            .iter()
            .filter(|thunk| matches!(thunk, Thunk::Unknown(_)))
            .count()
    }
}

struct RawDescriptor {
    original_first_thunk: u32,
    name_rva: u32,
    first_thunk: u32,
    timestamp: u32,
    forwarder_chain: u32,
}

fn read_ptr(data: &[u8], offset: usize, kind: PeKind) -> Option<u64> {
    match kind {
        PeKind::Pe32 => read_u32(data, offset).map(u64::from),
        PeKind::Pe32Plus => read_u64(data, offset),
    }
}

fn write_ptr(data: &mut [u8], offset: usize, value: u64, kind: PeKind) -> bool {
    match kind {
        PeKind::Pe32 => u32::try_from(value).is_ok_and(|v| write_u32(data, offset, v)),
        PeKind::Pe32Plus => write_u64(data, offset, value),
    }
}

fn push_ptr(out: &mut Vec<u8>, value: u64, kind: PeKind) {
    match kind {
        PeKind::Pe32 => out.extend_from_slice(&(value as u32).to_le_bytes()),
        PeKind::Pe32Plus => out.extend_from_slice(&value.to_le_bytes()),
    }
}

fn read_cstr(data: &[u8], offset: usize, max_len: usize) -> Option<String> {
    let tail = data.get(offset..)?;
    let window = tail.get(..tail.len().min(max_len))?;
    let end = window.iter().position(|&b| b == 0)?;
    if end == 0 {
        return None;
    }
    let bytes = &window[..end];
    if !bytes.iter().all(|&b| (0x20..0x7F).contains(&b)) {
        return None;
    }
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}

fn is_dll_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const EXTENSIONS: [&str; 6] = [".dll", ".exe", ".sys", ".drv", ".ocx", ".cpl"];
    EXTENSIONS.iter().any(|ext| lower.ends_with(ext))
}

// IMAGE_IMPORT_DESCRIPTOR: OriginalFirstThunk +0, TimeDateStamp +4,
// ForwarderChain +8, Name +12, FirstThunk +16.
fn descriptor_at(data: &[u8], offset: usize) -> Option<RawDescriptor> {
    let raw = data.get(offset..offset.checked_add(20)?)?;
    let field = |at: usize| u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
    Some(RawDescriptor {
        original_first_thunk: field(0),
        timestamp: field(4),
        forwarder_chain: field(8),
        name_rva: field(12),
        first_thunk: field(16),
    })
}

fn is_null_descriptor(descriptor: &RawDescriptor) -> bool {
    descriptor.original_first_thunk == 0
        && descriptor.name_rva == 0
        && descriptor.first_thunk == 0
        && descriptor.timestamp == 0
        && descriptor.forwarder_chain == 0
}

fn valid_descriptor(data: &[u8], descriptor: &RawDescriptor) -> Option<String> {
    if descriptor.name_rva == 0 {
        return None;
    }
    if descriptor.original_first_thunk == 0 && descriptor.first_thunk == 0 {
        return None;
    }
    let name = read_cstr(data, descriptor.name_rva as usize, MAX_NAME_LEN)?;
    if !is_dll_name(&name) {
        return None;
    }
    Some(name)
}

fn walk_descriptor_chain(data: &[u8], start: usize) -> Vec<RawDescriptor> {
    let mut chain = Vec::new();
    let mut offset = start;
    for _ in 0..MAX_DESCRIPTORS {
        let Some(descriptor) = descriptor_at(data, offset) else {
            break;
        };
        if is_null_descriptor(&descriptor) {
            break;
        }
        if valid_descriptor(data, &descriptor).is_none() {
            break;
        }
        chain.push(descriptor);
        offset = offset.saturating_add(20);
    }
    chain
}

fn scan_descriptor_chains(data: &[u8], info: &PeInfo) -> Option<(usize, Vec<RawDescriptor>)> {
    let mut best: Option<(usize, Vec<RawDescriptor>)> = None;
    for section in info.sections(data) {
        if section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0 {
            continue;
        }
        let start = section.virtual_address as usize;
        let end = start
            .saturating_add(section.size_of_raw_data as usize)
            .min(data.len());
        if end <= start.saturating_add(20) {
            continue;
        }
        let mut offset = start;
        while offset + 20 <= end {
            if let Some(descriptor) = descriptor_at(data, offset) {
                if !is_null_descriptor(&descriptor) && valid_descriptor(data, &descriptor).is_some()
                {
                    let mut chain = vec![descriptor];
                    let mut next = offset + 20;
                    while chain.len() < MAX_DESCRIPTORS && next + 20 <= end {
                        let Some(candidate) = descriptor_at(data, next) else {
                            break;
                        };
                        if is_null_descriptor(&candidate)
                            || valid_descriptor(data, &candidate).is_none()
                        {
                            break;
                        }
                        chain.push(candidate);
                        next += 20;
                    }
                    let better = match &best {
                        Some((_, current)) => chain.len() > current.len(),
                        None => true,
                    };
                    if better {
                        best = Some((offset, chain));
                    }
                }
            }
            offset += 4;
        }
    }
    best
}

struct ModuleTable {
    sorted: Vec<ModuleInfo>,
}

impl ModuleTable {
    fn new(mut modules: Vec<ModuleInfo>) -> Self {
        modules.retain(|m| m.base != 0 && m.size != 0);
        modules.sort_by_key(|m| m.base);
        modules.truncate(MAX_MODULES);
        Self { sorted: modules }
    }

    fn owner(&self, ptr: u64, exclude_base: u64, exclude_end: u64) -> Option<&ModuleInfo> {
        if ptr >= exclude_base && ptr < exclude_end {
            return None;
        }
        let index = self.sorted.partition_point(|m| m.base <= ptr);
        if index == 0 {
            return None;
        }
        let candidate = &self.sorted[index - 1];
        let end = candidate.base.saturating_add(candidate.size as u64);
        if ptr >= candidate.base && ptr < end && candidate.base != exclude_base {
            Some(candidate)
        } else {
            None
        }
    }
}

#[derive(Clone)]
enum ExportName {
    Named(String),
    Ordinal(u16),
}

struct ExportTable {
    sorted: Vec<(u64, ExportName)>,
}

struct ResolvedExport {
    dll: String,
    base: u64,
    name: Option<String>,
    ordinal: u16,
}

struct ExportResolver<'a> {
    process: &'a OwnedHandle,
    modules: &'a ModuleTable,
    exclude_base: u64,
    exclude_end: u64,
    cache: HashMap<u64, Option<ExportTable>>,
}

fn module_file_name(module: &ModuleInfo) -> String {
    if !module.name.is_empty() {
        return module.name.clone();
    }
    module
        .path
        .rsplit(['\\', '/'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown.dll")
        .to_string()
}

fn read_remote(process: &OwnedHandle, address: u64, size: usize) -> Option<Vec<u8>> {
    if size == 0 || size > MAX_REMOTE_READ {
        return None;
    }
    let mut buffer = vec![0u8; size];
    if sys::read_memory(process, address, &mut buffer) {
        Some(buffer)
    } else {
        None
    }
}

fn read_remote_cstr(process: &OwnedHandle, address: u64, max_len: usize) -> Option<String> {
    let page_offset = (address as usize) & 0xFFF;
    let limit = (0x1000 - page_offset).min(max_len);
    if limit < 2 {
        return None;
    }
    let buffer = read_remote(process, address, limit)?;
    let end = buffer.iter().position(|&b| b == 0)?;
    if end == 0 {
        return None;
    }
    let bytes = &buffer[..end];
    if !bytes.iter().all(|&b| (0x20..0x7F).contains(&b)) {
        return None;
    }
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}

fn load_export_table(process: &OwnedHandle, module: &ModuleInfo) -> Option<ExportTable> {
    let header = read_remote(process, module.base, 0x2000)
        .or_else(|| read_remote(process, module.base, 0x1000))?;
    let info = PeInfo::parse(&header).ok()?;
    let (dir_rva, dir_size) = info.data_directory(&header, pe::DIR_EXPORT)?;
    if dir_rva == 0 || dir_size < 40 {
        return None;
    }
    let dir_addr = module.base.checked_add(dir_rva as u64)?;
    let dir = read_remote(process, dir_addr, 40)?;
    let export_base = read_u32(&dir, 16)?;
    let number_of_functions = read_u32(&dir, 20)? as usize;
    let number_of_names = read_u32(&dir, 24)? as usize;
    let eat_rva = read_u32(&dir, 28)?;
    let enpt_rva = read_u32(&dir, 32)?;
    let eot_rva = read_u32(&dir, 36)?;
    if number_of_functions == 0
        || number_of_functions > MAX_EXPORT_FUNCTIONS
        || number_of_names > MAX_EXPORT_NAMES
        || eat_rva == 0
    {
        return None;
    }
    if number_of_names > 0 && (enpt_rva == 0 || eot_rva == 0) {
        return None;
    }

    let eat_addr = module.base.checked_add(eat_rva as u64)?;
    let eat_raw = read_remote(process, eat_addr, number_of_functions.checked_mul(4)?)?;
    let enpt_raw = if number_of_names > 0 {
        Some(read_remote(
            process,
            module.base.checked_add(enpt_rva as u64)?,
            number_of_names.checked_mul(4)?,
        )?)
    } else {
        None
    };
    let eot_raw = if number_of_names > 0 {
        Some(read_remote(
            process,
            module.base.checked_add(eot_rva as u64)?,
            number_of_names.checked_mul(2)?,
        )?)
    } else {
        None
    };

    let mut named: Vec<Option<String>> = vec![None; number_of_functions];
    if let (Some(enpt_raw), Some(eot_raw)) = (enpt_raw, eot_raw) {
        for index in 0..number_of_names {
            let Some(name_rva) = read_u32(&enpt_raw, index * 4) else {
                continue;
            };
            let Some(ordinal_index) = read_u16(&eot_raw, index * 2).map(usize::from) else {
                continue;
            };
            if ordinal_index >= number_of_functions || named[ordinal_index].is_some() {
                continue;
            }
            let Some(name_addr) = module.base.checked_add(name_rva as u64) else {
                continue;
            };
            if let Some(name) = read_remote_cstr(process, name_addr, MAX_NAME_LEN) {
                named[ordinal_index] = Some(name);
            }
        }
    }

    let dir_end = dir_rva.saturating_add(dir_size);
    let mut sorted = Vec::new();
    for (index, name_slot) in named.iter().enumerate() {
        let Some(rva) = read_u32(&eat_raw, index * 4) else {
            continue;
        };
        if rva == 0 {
            continue;
        }
        // Forwarder strings live inside the export directory and are never IAT targets.
        if rva >= dir_rva && rva < dir_end {
            continue;
        }
        let ordinal = export_base.wrapping_add(index as u32);
        if ordinal > u32::from(u16::MAX) {
            continue;
        }
        let Some(address) = module.base.checked_add(rva as u64) else {
            continue;
        };
        let export = match name_slot {
            Some(name) => ExportName::Named(name.clone()),
            None => ExportName::Ordinal(ordinal as u16),
        };
        sorted.push((address, export));
    }
    sorted.sort_by_key(|(address, _)| *address);
    sorted.dedup_by_key(|(address, _)| *address);
    Some(ExportTable { sorted })
}

impl<'a> ExportResolver<'a> {
    fn new(
        process: &'a OwnedHandle,
        modules: &'a ModuleTable,
        exclude_base: u64,
        exclude_end: u64,
    ) -> Self {
        Self {
            process,
            modules,
            exclude_base,
            exclude_end,
            cache: HashMap::new(),
        }
    }

    fn resolve(&mut self, ptr: u64) -> Option<ResolvedExport> {
        let owner = self
            .modules
            .owner(ptr, self.exclude_base, self.exclude_end)?
            .clone();
        if !self.cache.contains_key(&owner.base) {
            let table = load_export_table(self.process, &owner);
            self.cache.insert(owner.base, table);
        }
        let table = self.cache.get(&owner.base)?.as_ref()?;
        let index = table.sorted.partition_point(|(address, _)| *address < ptr);
        let (address, export) = table.sorted.get(index)?;
        if *address != ptr {
            return None;
        }
        let dll = module_file_name(&owner);
        Some(match export {
            ExportName::Named(name) => ResolvedExport {
                dll,
                base: owner.base,
                name: Some(name.clone()),
                ordinal: 0,
            },
            ExportName::Ordinal(ordinal) => ResolvedExport {
                dll,
                base: owner.base,
                name: None,
                ordinal: *ordinal,
            },
        })
    }
}

/// Parses an RVA-based thunk array (INT or unmodified IAT). Returns `None` when
/// the array is not a well-formed zero-terminated list of hint/name RVAs or ordinals.
fn parse_rva_thunks(data: &[u8], rva: u32, kind: PeKind) -> Option<Vec<Thunk>> {
    if rva == 0 || (rva as usize) % 4 != 0 {
        return None;
    }
    let ptr_size = kind.pointer_size();
    let ordinal_flag = kind.ordinal_flag();
    let start = rva as usize;
    let mut entries = Vec::new();
    for index in 0..MAX_THUNKS_PER_MODULE {
        let offset = start.checked_add(index.checked_mul(ptr_size)?)?;
        let value = read_ptr(data, offset, kind)?;
        if value == 0 {
            return if entries.is_empty() {
                None
            } else {
                Some(entries)
            };
        }
        if value & ordinal_flag != 0 {
            entries.push(Thunk::Ordinal((value & 0xFFFF) as u16));
            continue;
        }
        if value >= data.len() as u64 {
            return None;
        }
        let value = usize::try_from(value).ok()?;
        let hint = read_u16(data, value)?;
        let name = read_cstr(data, value.checked_add(2)?, MAX_NAME_LEN)?;
        entries.push(Thunk::ByName { hint, name });
    }
    None
}

/// Reads an in-memory IAT block and resolves every slot through module exports.
/// Returns `None` when the block is out of bounds or lacks a zero terminator.
fn parse_resolved_iat(
    data: &[u8],
    rva: u32,
    kind: PeKind,
    resolver: &mut ExportResolver<'_>,
) -> Option<Vec<Thunk>> {
    if rva == 0 || (rva as usize) % 4 != 0 {
        return None;
    }
    let ptr_size = kind.pointer_size();
    let start = rva as usize;
    let mut entries = Vec::new();
    for index in 0..MAX_THUNKS_PER_MODULE {
        let offset = start.checked_add(index.checked_mul(ptr_size)?)?;
        let value = read_ptr(data, offset, kind)?;
        if value == 0 {
            return if entries.is_empty() {
                None
            } else {
                Some(entries)
            };
        }
        if let Some(resolved) = resolver.resolve(value) {
            let thunk = match resolved.name {
                Some(name) => Thunk::ByName { hint: 0, name },
                None => Thunk::Ordinal(resolved.ordinal),
            };
            entries.push(thunk);
            continue;
        }
        // A bound or unresolved pointer is kept as an explicit placeholder.
        entries.push(Thunk::Unknown(value));
    }
    None
}

fn iat_slot_count_matches(data: &[u8], rva: u32, expected: usize, kind: PeKind) -> bool {
    if rva == 0 || (rva as usize) % 4 != 0 {
        return false;
    }
    let ptr_size = kind.pointer_size();
    let Some(bytes) = expected
        .checked_add(1)
        .and_then(|n| n.checked_mul(ptr_size))
    else {
        return false;
    };
    let start = rva as usize;
    if start.checked_add(bytes).is_none_or(|end| end > data.len()) {
        return false;
    }
    for index in 0..expected {
        match read_ptr(data, start + index * ptr_size, kind) {
            Some(value) if value != 0 => {}
            _ => return false,
        }
    }
    read_ptr(data, start + expected * ptr_size, kind) == Some(0)
}

fn ranges_overlap(start: usize, end: usize, ranges: &[(usize, usize)]) -> bool {
    ranges.iter().any(|&(a, b)| start < b && a < end)
}

fn autoscan_iat(
    data: &[u8],
    info: &PeInfo,
    resolver: &mut ExportResolver<'_>,
    excluded: &[(usize, usize)],
    issues: &mut Vec<String>,
) -> Vec<ImportModule> {
    let kind = info.kind;
    let ptr_size = kind.pointer_size();
    let mut found: Vec<ImportModule> = Vec::new();
    let mut seen_rvas: HashSet<u32> = HashSet::new();

    for section in info.sections(data) {
        if section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0 {
            continue;
        }
        let start = section.virtual_address as usize;
        let end = start
            .saturating_add(section.size_of_raw_data as usize)
            .min(data.len());
        if end <= start + ptr_size {
            continue;
        }
        let start = align_up(start, ptr_size).unwrap_or(start);
        let mut offset = start;
        let mut run: Vec<Thunk> = Vec::new();
        let mut run_start = 0usize;
        let mut run_owner = 0u64;
        let mut run_dll = String::new();

        let mut flush = |run: &mut Vec<Thunk>,
                         run_start: usize,
                         run_owner: u64,
                         run_dll: &mut String,
                         found: &mut Vec<ImportModule>| {
            if run.len() >= 2
                && run_start % ptr_size == 0
                && u32::try_from(run_start).is_ok()
                && !ranges_overlap(run_start, run_start + (run.len() + 1) * ptr_size, excluded)
            {
                let rva = run_start as u32;
                if seen_rvas.insert(rva) {
                    found.push(ImportModule {
                        dll_name: std::mem::take(run_dll),
                        entries: std::mem::take(run),
                        iat_candidate: Some(rva),
                    });
                }
            }
            run.clear();
            run_dll.clear();
            let _ = run_owner;
        };

        while offset + ptr_size <= end {
            let Some(value) = read_ptr(data, offset, kind) else {
                break;
            };
            if value == 0 {
                flush(&mut run, run_start, run_owner, &mut run_dll, &mut found);
                offset += ptr_size;
                continue;
            }
            let Some(resolved) = resolver.resolve(value) else {
                run.clear();
                run_dll.clear();
                run_owner = 0;
                offset += ptr_size;
                continue;
            };
            if run.is_empty() {
                run_start = offset;
                run_owner = resolved.base;
            } else if resolved.base != run_owner {
                // Module boundary without a zero terminator: restart the run.
                run.clear();
                run_dll.clear();
                run_start = offset;
                run_owner = resolved.base;
            }
            if run.is_empty() {
                run_dll = resolved.dll;
            }
            let thunk = match resolved.name {
                Some(name) => Thunk::ByName { hint: 0, name },
                None => Thunk::Ordinal(resolved.ordinal),
            };
            run.push(thunk);
            offset += ptr_size;
        }
        if !run.is_empty() {
            // No zero terminator before the section end: discard the partial run.
            if run.len() >= 2 {
                issues.push(format!(
                    "IAT scan: discarded unterminated run of {} entries at RVA 0x{:X}",
                    run.len(),
                    run_start
                ));
            }
        }
    }
    found
}

fn descriptor_modules(
    data: &[u8],
    descriptors: &[RawDescriptor],
    info: &PeInfo,
    resolver: &mut ExportResolver<'_>,
    issues: &mut Vec<String>,
) -> Vec<ImportModule> {
    let kind = info.kind;
    let mut modules = Vec::new();
    for descriptor in descriptors {
        let Some(dll_name) = valid_descriptor(data, descriptor) else {
            continue;
        };
        let mut entries = parse_rva_thunks(data, descriptor.original_first_thunk, kind);
        let mut iat_candidate = None;

        if let Some(list) = entries.take() {
            if descriptor.first_thunk != 0
                && iat_slot_count_matches(data, descriptor.first_thunk, list.len(), kind)
            {
                iat_candidate = Some(descriptor.first_thunk);
            } else if descriptor.first_thunk != 0 {
                issues.push(format!(
                    "{dll_name}: original IAT at RVA 0x{:X} does not match {} thunks; allocating a new IAT",
                    descriptor.first_thunk,
                    list.len()
                ));
            }
            if list.is_empty() {
                continue;
            }
            modules.push(ImportModule {
                dll_name,
                entries: list,
                iat_candidate,
            });
            continue;
        }

        // OriginalFirstThunk is unusable: recover the import list from the IAT itself.
        if descriptor.first_thunk == 0 {
            issues.push(format!(
                "{dll_name}: descriptor has no usable thunk table; skipped"
            ));
            continue;
        }
        let Some(list) = parse_resolved_iat(data, descriptor.first_thunk, kind, resolver) else {
            issues.push(format!(
                "{dll_name}: IAT at RVA 0x{:X} is unreadable or unterminated; skipped",
                descriptor.first_thunk
            ));
            continue;
        };
        if iat_slot_count_matches(data, descriptor.first_thunk, list.len(), kind) {
            iat_candidate = Some(descriptor.first_thunk);
        }
        modules.push(ImportModule {
            dll_name,
            entries: list,
            iat_candidate,
        });
    }
    modules
}

struct SectionWriter<'a> {
    data: &'a mut Vec<u8>,
    base_rva: u32,
}

impl<'a> SectionWriter<'a> {
    fn len(&self) -> usize {
        self.data.len()
    }

    fn rva_of(&self, offset: usize) -> Result<u32> {
        let rva = (self.base_rva as u64)
            .checked_add(offset as u64)
            .ok_or(DumpError::ImageTooLarge(offset))?;
        u32::try_from(rva).map_err(|_| DumpError::ImageTooLarge(rva as usize))
    }

    fn align(&mut self, alignment: usize) -> Result<()> {
        let target = align_up(self.len(), alignment)
            .ok_or_else(|| DumpError::InvalidPe("section alignment overflow".into()))?;
        self.data.resize(target, 0);
        Ok(())
    }

    fn push_cstr(&mut self, text: &str) -> Result<u32> {
        let offset = self.len();
        self.data.extend_from_slice(text.as_bytes());
        self.data.push(0);
        self.rva_of(offset)
    }

    fn push_hint_name(&mut self, hint: u16, name: &str) -> Result<u32> {
        self.align(2)?;
        let offset = self.len();
        self.data.extend_from_slice(&hint.to_le_bytes());
        self.data.extend_from_slice(name.as_bytes());
        self.data.push(0);
        self.rva_of(offset)
    }
}

fn write_import_section(
    buf: &mut Vec<u8>,
    info: &PeInfo,
    modules: &mut [ImportModule],
    notes: &mut Vec<String>,
) -> Result<ImportStats> {
    let kind = info.kind;
    let ptr_size = kind.pointer_size();
    let section_alignment = if is_power_of_two_in(info.section_alignment, 0x200, 0x10000) {
        info.section_alignment as usize
    } else {
        0x1000
    };
    let file_alignment = if is_power_of_two_in(info.file_alignment, 0x200, 0x10000) {
        info.file_alignment as usize
    } else {
        0x1000
    };
    let new_section_rva = align_up(buf.len(), section_alignment)
        .ok_or_else(|| DumpError::InvalidPe("section RVA alignment overflow".into()))?;

    let mut writer = SectionWriter {
        data: &mut Vec::new(),
        base_rva: u32::try_from(new_section_rva)
            .map_err(|_| DumpError::ImageTooLarge(new_section_rva))?,
    };
    let descriptor_bytes = modules
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_mul(20))
        .ok_or(DumpError::ImageTooLarge(modules.len()))?;
    writer.data.resize(descriptor_bytes, 0);

    let mut name_rvas = Vec::with_capacity(modules.len());
    for module in modules.iter() {
        name_rvas.push(writer.push_cstr(&module.dll_name)?);
    }

    let mut thunk_values: Vec<Vec<u64>> = Vec::with_capacity(modules.len());
    for module in modules.iter() {
        let mut values = Vec::with_capacity(module.entries.len());
        for thunk in &module.entries {
            let value = match thunk {
                Thunk::Ordinal(ordinal) => kind.ordinal_flag() | u64::from(*ordinal),
                Thunk::ByName { hint, name } => u64::from(writer.push_hint_name(*hint, name)?),
                Thunk::Unknown(pointer) => {
                    let synthesized = format!("unknown_{pointer:x}");
                    u64::from(writer.push_hint_name(0, &synthesized)?)
                }
            };
            values.push(value);
        }
        thunk_values.push(values);
    }

    writer.align(ptr_size)?;
    let mut int_rvas = Vec::with_capacity(modules.len());
    for values in &thunk_values {
        int_rvas.push(writer.rva_of(writer.len())?);
        for &value in values {
            push_ptr(writer.data, value, kind);
        }
        push_ptr(writer.data, 0, kind);
    }

    // Decide in-place eligibility now that the final patch ranges are known.
    let mut patched_ranges: Vec<(usize, usize)> = Vec::new();
    let mut in_place_flags = vec![false; modules.len()];
    let mut first_thunk_rvas = vec![0u32; modules.len()];
    let mut new_iat_count = 0usize;
    let mut in_place_count = 0usize;
    for (index, module) in modules.iter().enumerate() {
        let candidate = module.iat_candidate;
        let mut usable = false;
        if let Some(rva) = candidate {
            if iat_slot_count_matches(buf, rva, module.entries.len(), kind) {
                let start = rva as usize;
                let end = start + (module.entries.len() + 1) * ptr_size;
                if !ranges_overlap(start, end, &patched_ranges) {
                    usable = true;
                    patched_ranges.push((start, end));
                }
            }
        }
        if usable {
            in_place_flags[index] = true;
            in_place_count += 1;
            first_thunk_rvas[index] = candidate.unwrap_or(0);
        } else {
            new_iat_count += 1;
        }
    }
    for (index, values) in thunk_values.iter().enumerate() {
        if in_place_flags[index] {
            continue;
        }
        // Each new IAT is (entries + 1) pointers; arrays stay pointer-aligned.
        first_thunk_rvas[index] = writer.rva_of(writer.len())?;
        for &value in values {
            push_ptr(writer.data, value, kind);
        }
        push_ptr(writer.data, 0, kind);
    }

    for (index, module) in modules.iter().enumerate() {
        if in_place_flags[index] {
            let rva = first_thunk_rvas[index] as usize;
            for (slot, &value) in thunk_values[index].iter().enumerate() {
                if !write_ptr(buf, rva + slot * ptr_size, value, kind) {
                    return Err(DumpError::InvalidPe(format!(
                        "in-place IAT write out of bounds at RVA 0x{rva:X}"
                    )));
                }
            }
            if !write_ptr(buf, rva + module.entries.len() * ptr_size, 0, kind) {
                return Err(DumpError::InvalidPe(format!(
                    "in-place IAT terminator out of bounds at RVA 0x{rva:X}"
                )));
            }
        }
    }

    let descriptor_offset = 0usize;
    for index in 0..modules.len() {
        let at = descriptor_offset + index * 20;
        let first_thunk = first_thunk_rvas[index];
        let _ = write_u32(writer.data, at, int_rvas[index]);
        let _ = write_u32(writer.data, at + 4, 0);
        let _ = write_u32(writer.data, at + 8, 0);
        let _ = write_u32(writer.data, at + 12, name_rvas[index]);
        let _ = write_u32(writer.data, at + 16, first_thunk);
    }

    let content = std::mem::take(&mut *writer.data);
    let raw_size =
        align_up(content.len(), file_alignment).ok_or(DumpError::ImageTooLarge(content.len()))?;
    let raw_end = new_section_rva
        .checked_add(raw_size)
        .ok_or(DumpError::ImageTooLarge(new_section_rva))?;
    let new_size_of_image =
        align_up(raw_end, section_alignment).ok_or(DumpError::ImageTooLarge(raw_end))?;
    if new_size_of_image > MAX_IMAGE_SIZE {
        return Err(DumpError::ImageTooLarge(new_size_of_image));
    }
    let section_rva_u32 =
        u32::try_from(new_section_rva).map_err(|_| DumpError::ImageTooLarge(new_section_rva))?;
    let raw_u32 = u32::try_from(raw_size).map_err(|_| DumpError::ImageTooLarge(raw_size))?;
    let content_len_u32 =
        u32::try_from(content.len()).map_err(|_| DumpError::ImageTooLarge(content.len()))?;

    // Append the new section.
    buf.resize(new_section_rva, 0);
    buf.extend_from_slice(&content);
    buf.resize(new_size_of_image, 0);

    let section_slot = info
        .section_table
        .checked_add(
            info.number_of_sections
                .checked_mul(SECTION_HEADER_SIZE)
                .ok_or_else(|| DumpError::InvalidPe("section table overflow".into()))?,
        )
        .ok_or_else(|| DumpError::InvalidPe("section table overflow".into()))?;
    let section_bytes = buf
        .get_mut(section_slot..section_slot + SECTION_HEADER_SIZE)
        .ok_or_else(|| DumpError::InvalidPe("no room for import section header".into()))?;
    section_bytes.fill(0);
    section_bytes[0..8].copy_from_slice(IMPORT_SECTION_NAME);
    section_bytes[8..12].copy_from_slice(&content_len_u32.to_le_bytes());
    section_bytes[12..16].copy_from_slice(&section_rva_u32.to_le_bytes());
    section_bytes[16..20].copy_from_slice(&raw_u32.to_le_bytes());
    section_bytes[20..24].copy_from_slice(&section_rva_u32.to_le_bytes());
    section_bytes[36..40].copy_from_slice(&IMPORT_SECTION_CHARACTERISTICS.to_le_bytes());

    let opt = info.optional_offset;
    let _ = write_u32(buf, opt + 56, new_size_of_image as u32);
    let initialized = read_u32(buf, opt + 8).unwrap_or(0).saturating_add(raw_u32);
    let _ = write_u32(buf, opt + 8, initialized);
    let _ = write_u32(buf, opt + 64, 0);
    let _ = write_u16(
        buf,
        info.nt_offset + 6,
        (info.number_of_sections + 1) as u16,
    );

    let descriptors_u32 = descriptor_bytes as u32;
    let import_set = info.set_data_directory(buf, DIR_IMPORT, section_rva_u32, descriptors_u32);

    let mut min_iat = u32::MAX;
    let mut max_iat = 0u32;
    for (index, module) in modules.iter().enumerate() {
        let start = first_thunk_rvas[index];
        let span = ((module.entries.len() + 1) * ptr_size) as u32;
        min_iat = min_iat.min(start);
        max_iat = max_iat.max(start.saturating_add(span));
    }
    let (iat_rva, iat_size) = if min_iat < max_iat {
        (min_iat, max_iat - min_iat)
    } else {
        (0, 0)
    };
    let iat_set = info.set_data_directory(buf, DIR_IAT, iat_rva, iat_size);
    if !import_set || !iat_set {
        notes.push("data directory table is too small for IMPORT/IAT entries".into());
    }

    let unresolved: usize = modules.iter().map(ImportModule::unresolved).sum();
    let functions: usize = modules.iter().map(|m| m.entries.len()).sum();
    Ok(ImportStats {
        modules: modules.len(),
        functions,
        unresolved,
        from_header_dir: false,
        from_scan: false,
        from_iat_scan: false,
        in_place_modules: in_place_count,
        new_iat_modules: new_iat_count,
        added_section: true,
        section_rva: section_rva_u32,
        section_size: raw_u32,
        import_dir_rva: section_rva_u32,
        import_dir_size: descriptors_u32,
        iat_dir_rva: iat_rva,
        iat_dir_size: iat_size,
    })
}

/// Rebuilds the import directory in place inside a mapped-layout image buffer.
/// On success the buffer may grow by one page-aligned `.rimport` section.
pub fn rebuild_imports(
    buf: &mut Vec<u8>,
    process: &OwnedHandle,
    modules: &[ModuleInfo],
    target_base: u64,
    target_size: usize,
    options: &ImportOptions,
    notes: &mut Vec<String>,
) -> Result<ImportStats> {
    let info = PeInfo::parse(buf)?;
    let kind = info.kind;
    let table = ModuleTable::new(modules.to_vec());
    let exclude_end = target_base.saturating_add(target_size as u64);
    let mut resolver = ExportResolver::new(process, &table, target_base, exclude_end);
    let mut issues: Vec<String> = Vec::new();

    let mut descriptors: Vec<RawDescriptor> = Vec::new();
    let mut from_header_dir = false;
    let mut from_scan = false;
    if let Some((dir_rva, _dir_size)) = info.data_directory(buf, DIR_IMPORT) {
        if dir_rva != 0 && (dir_rva as usize) < buf.len() {
            descriptors = walk_descriptor_chain(buf, dir_rva as usize);
            from_header_dir = !descriptors.is_empty();
            if descriptors.is_empty() {
                issues.push(format!(
                    "import directory at RVA 0x{dir_rva:X} has no valid descriptors"
                ));
            }
        }
    }
    if descriptors.is_empty() && options.scan_imports {
        if let Some((offset, chain)) = scan_descriptor_chains(buf, &info) {
            notes.push(format!(
                "import descriptors recovered by section scan at RVA 0x{offset:X}"
            ));
            descriptors = chain;
            from_scan = true;
        }
    }

    let mut found = if descriptors.is_empty() {
        Vec::new()
    } else {
        descriptor_modules(buf, &descriptors, &info, &mut resolver, &mut issues)
    };

    // Ranges already claimed by descriptors are excluded from IAT autosearch.
    let ptr_size = kind.pointer_size();
    let mut excluded_ranges: Vec<(usize, usize)> = Vec::new();
    for module in &found {
        if let Some(rva) = module.iat_candidate {
            let start = rva as usize;
            let end = start + (module.entries.len() + 1) * ptr_size;
            excluded_ranges.push((start, end));
        }
    }

    let mut from_iat_scan = false;
    let want_iat_scan = options.iat_scan || found.is_empty();
    if want_iat_scan {
        let scanned = autoscan_iat(buf, &info, &mut resolver, &excluded_ranges, &mut issues);
        if !scanned.is_empty() {
            from_iat_scan = true;
            found.extend(scanned);
        }
    }

    for issue in &issues {
        notes.push(issue.clone());
    }

    let mut modules_found: Vec<ImportModule> = found
        .into_iter()
        .filter(|module| !module.entries.is_empty())
        .collect();

    if modules_found.is_empty() {
        notes.push("no imports recovered; IMPORT and IAT directories cleared".into());
        let info = PeInfo::parse(buf)?;
        let _ = info.set_data_directory(buf, DIR_IMPORT, 0, 0);
        let _ = info.set_data_directory(buf, DIR_IAT, 0, 0);
        return Ok(ImportStats {
            from_header_dir,
            from_scan,
            from_iat_scan,
            ..ImportStats::default()
        });
    }

    // Cap the module count so the rebuilt descriptors remain sane.
    if modules_found.len() > MAX_DESCRIPTORS {
        notes.push(format!(
            "import module count {} truncated to {MAX_DESCRIPTORS}",
            modules_found.len()
        ));
        modules_found.truncate(MAX_DESCRIPTORS);
    }

    let mut stats = write_import_section(buf, &info, &mut modules_found, notes)?;
    stats.from_header_dir = from_header_dir;
    stats.from_scan = from_scan;
    stats.from_iat_scan = from_iat_scan;
    notes.push(format!(
        "built {} imports across {} module(s) in .rimport at RVA 0x{:X} ({} patched in place, {} new IAT, {} unresolved)",
        stats.functions,
        stats.modules,
        stats.section_rva,
        stats.in_place_modules,
        stats.new_iat_modules,
        stats.unresolved
    ));
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_is_parsed() {
        let mut buf = vec![0u8; 0x200];
        buf[0x100..0x108].copy_from_slice(b"kernel32");
        buf[0x108..0x10D].copy_from_slice(b".dll\0");
        let base = 0x40usize;
        buf[base..base + 4].copy_from_slice(&0x200u32.to_le_bytes());
        buf[base + 4..base + 8].copy_from_slice(&0u32.to_le_bytes());
        buf[base + 8..base + 12].copy_from_slice(&0u32.to_le_bytes());
        buf[base + 12..base + 16].copy_from_slice(&0x100u32.to_le_bytes());
        buf[base + 16..base + 20].copy_from_slice(&0x300u32.to_le_bytes());
        let descriptor = descriptor_at(&buf, base).expect("descriptor");
        assert_eq!(descriptor.name_rva, 0x100);
        assert_eq!(descriptor.original_first_thunk, 0x200);
        assert_eq!(descriptor.first_thunk, 0x300);
        assert_eq!(
            valid_descriptor(&buf, &descriptor).as_deref(),
            Some("kernel32.dll")
        );
    }

    #[test]
    fn cstr_and_dll_name() {
        let data = b"abc\0";
        assert_eq!(read_cstr(data, 0, 16).as_deref(), Some("abc"));
        assert_eq!(read_cstr(data, 1, 3).as_deref(), Some("bc"));
        assert_eq!(read_cstr(data, 0, 3), None);
        assert!(is_dll_name("KERNEL32.DLL"));
        assert!(is_dll_name("ntdll.dll"));
        assert!(!is_dll_name("kernel32"));
        assert!(!is_dll_name("bad.dll.exe.txt"));
    }

    /// Minimal mapped-layout PE32+ with one 4 KiB `.text` section.
    fn synthetic_pe() -> Vec<u8> {
        let mut buf = vec![0u8; 0x2000];
        buf[0..2].copy_from_slice(b"MZ");
        let put32 = |buf: &mut Vec<u8>, at: usize, value: u32| {
            buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
        };
        let put16 = |buf: &mut Vec<u8>, at: usize, value: u16| {
            buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
        };
        put32(&mut buf, 0x3C, 0x80);
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        put16(&mut buf, 0x84, 0x8664);
        put16(&mut buf, 0x86, 1);
        put16(&mut buf, 0x94, 240);
        put16(&mut buf, 0x96, 0x22);
        let opt = 0x98;
        put16(&mut buf, opt, 0x20B);
        put32(&mut buf, opt + 16, 0x1000);
        buf[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        put32(&mut buf, opt + 32, 0x1000);
        put32(&mut buf, opt + 36, 0x200);
        put32(&mut buf, opt + 56, 0x2000);
        put32(&mut buf, opt + 60, 0x200);
        put32(&mut buf, opt + 108, 16);
        let sec = 0x188;
        buf[sec..sec + 5].copy_from_slice(b".text");
        put32(&mut buf, sec + 8, 0x1000);
        put32(&mut buf, sec + 12, 0x1000);
        put32(&mut buf, sec + 16, 0x1000);
        put32(&mut buf, sec + 20, 0x1000);
        put32(&mut buf, sec + 36, 0x6000_0020);
        buf
    }

    #[test]
    fn writes_import_section_and_verifies() {
        let mut buf = synthetic_pe();
        let info = PeInfo::parse(&buf).expect("parse");
        let mut modules = vec![ImportModule {
            dll_name: "KERNEL32.dll".into(),
            entries: vec![
                Thunk::ByName {
                    hint: 0,
                    name: "GetProcAddress".into(),
                },
                Thunk::Ordinal(5),
                Thunk::Unknown(0x7FF6_1234_5678),
            ],
            iat_candidate: None,
        }];
        let mut notes = Vec::new();
        let stats =
            write_import_section(&mut buf, &info, &mut modules, &mut notes).expect("rebuild");
        assert!(stats.added_section);
        assert_eq!(stats.modules, 1);
        assert_eq!(stats.functions, 3);
        assert_eq!(stats.unresolved, 1);
        assert_eq!(stats.new_iat_modules, 1);
        assert_eq!(stats.in_place_modules, 0);
        assert_eq!(stats.section_rva, 0x2000);

        let report = crate::verify::verify_image(&buf).expect("verify");
        assert!(report.issues.is_empty(), "issues: {:?}", report.issues);
        assert!(report.mapped_layout);
        assert_eq!(report.import_modules, 1);
        assert_eq!(report.import_functions, 3);
        assert_eq!(
            report.import_unresolved_names, 1,
            "synthesized unknown name should be counted"
        );

        let new_info = PeInfo::parse(&buf).expect("parse rebuilt");
        assert_eq!(new_info.number_of_sections, 2);
        let last = new_info.sections(&buf).pop().expect("last section");
        assert_eq!(last.name_string(), ".rimport");
        let (import_rva, _) = new_info
            .data_directory(&buf, DIR_IMPORT)
            .expect("import dir");
        assert!(import_rva != 0);
    }
}
