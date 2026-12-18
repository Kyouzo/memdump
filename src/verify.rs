//! Structural verification of a dumped PE image.

use crate::errors::{DumpError, Result};
use crate::pe::{
    DIR_IAT, DIR_IMPORT, PeInfo, PeKind, SECTION_HEADER_SIZE, is_power_of_two_in, read_u16,
    read_u32, read_u64,
};

const MAX_VERIFY_DESCRIPTORS: usize = 256;
const MAX_VERIFY_THUNKS: usize = 65_536;
const MAX_VERIFY_NAME: usize = 512;

#[derive(Debug, Clone, Default)]
pub struct VerifyReport {
    pub issues: Vec<String>,
    pub sections: usize,
    pub mapped_layout: bool,
    pub has_import_dir: bool,
    pub import_modules: usize,
    pub import_functions: usize,
    pub import_unresolved_names: usize,
    pub file_size: usize,
    pub size_of_image: u32,
}

impl VerifyReport {
    pub fn is_clean(&self) -> bool {
        self.issues.is_empty()
    }
}

fn read_ptr(data: &[u8], offset: usize, kind: PeKind) -> Option<u64> {
    match kind {
        PeKind::Pe32 => read_u32(data, offset).map(u64::from),
        PeKind::Pe32Plus => read_u64(data, offset),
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

fn validate_thunk(
    data: &[u8],
    value: u64,
    kind: PeKind,
    issues: &mut Vec<String>,
    context: &str,
) -> bool {
    if value == 0 {
        issues.push(format!("{context}: zero thunk in the middle of the table"));
        return false;
    }
    if value & kind.ordinal_flag() != 0 {
        return true;
    }
    if value >= data.len() as u64 {
        issues.push(format!(
            "{context}: hint/name RVA 0x{value:X} is outside the image"
        ));
        return false;
    }
    let offset = value as usize;
    if read_u16(data, offset).is_none() {
        issues.push(format!(
            "{context}: truncated hint/name entry at RVA 0x{value:X}"
        ));
        return false;
    }
    if read_cstr(data, offset + 2, MAX_VERIFY_NAME).is_none() {
        issues.push(format!(
            "{context}: invalid import name string at RVA 0x{value:X}"
        ));
        return false;
    }
    true
}

/// Reads a zero-terminated thunk array starting at `rva`. Returns `None` when the
/// array is out of bounds or not zero-terminated within the cap.
fn read_thunk_array(
    data: &[u8],
    rva: u32,
    kind: PeKind,
    issues: &mut Vec<String>,
    context: &str,
) -> Option<Vec<u64>> {
    if rva == 0 {
        return None;
    }
    let ptr_size = kind.pointer_size();
    let start = rva as usize;
    if start >= data.len() {
        issues.push(format!(
            "{context}: thunk array RVA 0x{rva:X} is out of bounds"
        ));
        return None;
    }
    let mut values = Vec::new();
    for index in 0..MAX_VERIFY_THUNKS {
        let Some(offset) = start.checked_add(index * ptr_size) else {
            break;
        };
        let Some(value) = read_ptr(data, offset, kind) else {
            issues.push(format!(
                "{context}: thunk array at RVA 0x{rva:X} is not zero-terminated"
            ));
            return None;
        };
        if value == 0 {
            return Some(values);
        }
        values.push(value);
    }
    issues.push(format!(
        "{context}: thunk array at RVA 0x{rva:X} exceeds {MAX_VERIFY_THUNKS} entries"
    ));
    None
}

fn verify_imports(data: &[u8], info: &PeInfo, report: &mut VerifyReport) {
    let Some((dir_rva, dir_size)) = info.data_directory(data, DIR_IMPORT) else {
        return;
    };
    if dir_rva == 0 {
        return;
    }
    report.has_import_dir = true;
    let dir_start = dir_rva as usize;
    let dir_end = dir_start.saturating_add(dir_size.max(20) as usize);
    if dir_end > data.len() {
        report.issues.push(format!(
            "imports: directory 0x{dir_rva:X}+0x{dir_size:X} exceeds the file"
        ));
    }
    if info
        .data_directory(data, DIR_IAT)
        .is_some_and(|(rva, _)| rva != 0)
    {
        let (iat_rva, iat_size) = info.data_directory(data, DIR_IAT).unwrap_or((0, 0));
        let end = (iat_rva as usize).saturating_add(iat_size as usize);
        if (iat_rva as usize) >= data.len() || end > data.len() {
            report.issues.push(format!(
                "imports: IAT directory 0x{iat_rva:X}+0x{iat_size:X} exceeds the file"
            ));
        }
        if (iat_rva as usize) % 4 != 0 {
            report.issues.push(format!(
                "imports: IAT directory RVA 0x{iat_rva:X} is not 4-byte aligned"
            ));
        }
    }

    let kind = info.kind;
    let ptr_size = kind.pointer_size();
    let mut offset = dir_start;
    let mut terminated = false;
    for _ in 0..MAX_VERIFY_DESCRIPTORS {
        let Some(raw) = data.get(offset..offset + 20) else {
            break;
        };
        let field =
            |at: usize| u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
        let original_first_thunk = field(0);
        let name_rva = field(12);
        let first_thunk = field(16);
        if original_first_thunk == 0
            && name_rva == 0
            && first_thunk == 0
            && field(4) == 0
            && field(8) == 0
        {
            terminated = true;
            break;
        }
        report.import_modules += 1;
        let module_label = read_cstr(data, name_rva as usize, MAX_VERIFY_NAME)
            .unwrap_or_else(|| format!("<invalid name @0x{name_rva:X}>"));
        if module_label.starts_with('<') {
            report.issues.push(format!(
                "imports: descriptor #{} has an invalid DLL name at RVA 0x{name_rva:X}",
                report.import_modules
            ));
        }
        if first_thunk == 0 {
            report
                .issues
                .push(format!("imports: {module_label}: FirstThunk is zero"));
            offset += 20;
            continue;
        }
        let context = format!("imports: {module_label}");
        let iat = read_thunk_array(data, first_thunk, kind, &mut report.issues, &context);
        let mut count = 0usize;
        if let Some(iat_slots) = &iat {
            count = iat_slots.len();
            for (index, &value) in iat_slots.iter().enumerate() {
                let _ = validate_thunk(
                    data,
                    value,
                    kind,
                    &mut report.issues,
                    &format!("{context} IAT[{index}]"),
                );
            }
            if (first_thunk as usize) % ptr_size != 0 {
                report.issues.push(format!(
                    "{context}: IAT RVA 0x{first_thunk:X} is not pointer-aligned"
                ));
            }
        }
        if original_first_thunk != 0 {
            if let Some(int_slots) = read_thunk_array(
                data,
                original_first_thunk,
                kind,
                &mut report.issues,
                &format!("{context} INT"),
            ) {
                for (index, &value) in int_slots.iter().enumerate() {
                    let _ = validate_thunk(
                        data,
                        value,
                        kind,
                        &mut report.issues,
                        &format!("{context} INT[{index}]"),
                    );
                    if value & kind.ordinal_flag() == 0 {
                        let rva = value as usize;
                        if let Some(name) = read_cstr(data, rva + 2, MAX_VERIFY_NAME) {
                            if name.starts_with("unknown_") {
                                report.import_unresolved_names += 1;
                            }
                        }
                    }
                }
                if let Some(iat_slots) = &iat {
                    if int_slots.len() != iat_slots.len() {
                        report.issues.push(format!(
                            "{context}: INT has {} entries but IAT has {}",
                            int_slots.len(),
                            iat_slots.len()
                        ));
                    }
                }
            }
        }
        report.import_functions += count;
        offset += 20;
    }
    if !terminated && report.import_modules > 0 {
        // Chain may end exactly at the directory end; only flag if a descriptor is
        // missing its terminator inside the image.
        let limit = dir_start.saturating_add(report.import_modules * 20 + 20);
        let has_null = data
            .get(limit - 20..limit)
            .is_some_and(|raw| raw.iter().all(|&b| b == 0));
        if !has_null {
            report.issues.push(
                "imports: descriptor chain has no null terminator within the directory".into(),
            );
        }
    }
}

/// Checks mapped layout, section bounds and rebuilt import structures.
pub fn verify_image(data: &[u8]) -> Result<VerifyReport> {
    let info = PeInfo::parse(data).map_err(|error| match error {
        DumpError::InvalidPe(message) => DumpError::InvalidPe(message),
        other => other,
    })?;
    let mut report = VerifyReport {
        file_size: data.len(),
        size_of_image: info.size_of_image,
        ..VerifyReport::default()
    };

    let default_section_alignment = if is_power_of_two_in(info.section_alignment, 0x200, 0x10000) {
        info.section_alignment
    } else {
        report.issues.push(format!(
            "invalid SectionAlignment 0x{:X}",
            info.section_alignment
        ));
        0x1000
    };
    let default_file_alignment = if is_power_of_two_in(info.file_alignment, 0x200, 0x10000) {
        info.file_alignment
    } else {
        report
            .issues
            .push(format!("invalid FileAlignment 0x{:X}", info.file_alignment));
        0x1000
    };
    let file_align = default_file_alignment as usize;

    if info.size_of_image == 0 {
        report.issues.push("SizeOfImage is zero".into());
    } else if (info.size_of_image as usize) % default_section_alignment as usize != 0 {
        report.issues.push(format!(
            "SizeOfImage 0x{:X} is not aligned to SectionAlignment 0x{:X}",
            info.size_of_image, default_section_alignment
        ));
    }
    if data.len() < info.size_of_image as usize {
        report.issues.push(format!(
            "file is truncated: 0x{:X} bytes < SizeOfImage 0x{:X}",
            data.len(),
            info.size_of_image
        ));
    } else if data.len() > info.size_of_image as usize {
        report.issues.push(format!(
            "file has 0x{:X} trailing bytes beyond SizeOfImage",
            data.len() - info.size_of_image as usize
        ));
    }
    if info.size_of_headers == 0 {
        report.issues.push("SizeOfHeaders is zero".into());
    } else {
        if (info.size_of_headers as usize) % file_align != 0 {
            report.issues.push(format!(
                "SizeOfHeaders 0x{:X} is not aligned to FileAlignment 0x{:X}",
                info.size_of_headers, file_align
            ));
        }
        if info.size_of_headers as usize > data.len() {
            report.issues.push("SizeOfHeaders exceeds the file".into());
        }
        if report.issues.is_empty()
            && info
                .section_offset(info.number_of_sections.saturating_sub(1))
                .is_some_and(|offset| offset + SECTION_HEADER_SIZE > info.size_of_headers as usize)
        {
            report
                .issues
                .push("section table extends past SizeOfHeaders".into());
        }
    }

    let sections = info.sections(data);
    report.sections = sections.len();
    if sections.is_empty() {
        report.issues.push("no sections".into());
    }
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut mapped = true;
    for section in &sections {
        let name = section.name_string();
        let va = section.virtual_address as usize;
        let raw = section.size_of_raw_data as usize;
        if section.virtual_size == 0 {
            report
                .issues
                .push(format!("section {name}: VirtualSize is zero"));
        }
        if va % default_section_alignment as usize != 0 {
            report.issues.push(format!(
                "section {name}: VirtualAddress 0x{va:X} is not aligned to SectionAlignment"
            ));
        }
        if raw % file_align != 0 {
            report.issues.push(format!(
                "section {name}: SizeOfRawData 0x{raw:X} is not aligned to FileAlignment"
            ));
        }
        if section.pointer_to_raw_data as usize != va {
            mapped = false;
            report.issues.push(format!(
                "section {name}: PointerToRawData 0x{:X} != VirtualAddress 0x{va:X}",
                section.pointer_to_raw_data
            ));
        }
        if va < info.size_of_headers as usize {
            report.issues.push(format!(
                "section {name}: VirtualAddress 0x{va:X} overlaps headers (SizeOfHeaders 0x{:X})",
                info.size_of_headers
            ));
        }
        if va.checked_add(raw).is_none_or(|end| end > data.len()) {
            report.issues.push(format!(
                "section {name}: raw range 0x{va:X}+0x{raw:X} exceeds the file"
            ));
            mapped = false;
        }
        if raw > 0 && section.virtual_size as usize > raw {
            report.issues.push(format!(
                "section {name}: VirtualSize 0x{:X} > SizeOfRawData 0x{raw:X} in mapped layout",
                section.virtual_size
            ));
        }
        if raw > 0 {
            ranges.push((va, va + raw));
        }
    }
    ranges.sort_by_key(|&(start, _)| start);
    for pair in ranges.windows(2) {
        if pair[1].0 < pair[0].1 {
            report.issues.push(format!(
                "sections overlap: 0x{:X}..0x{:X} and 0x{:X}..0x{:X}",
                pair[0].0, pair[0].1, pair[1].0, pair[1].1
            ));
        }
    }
    if info.number_of_sections > 0
        && (info.size_of_headers as usize)
            < info.section_table + info.number_of_sections * SECTION_HEADER_SIZE
    {
        report
            .issues
            .push("section table overlaps section data".into());
    }
    report.mapped_layout = mapped;
    verify_imports(data, &info, &mut report);
    Ok(report)
}
