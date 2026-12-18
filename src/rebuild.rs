//! Section-table and layout reconstruction.
//!
//! The dump buffer is a *memory-layout* image: RVA == file offset for every
//! section. Raw pointers are rewritten to the section RVA, and sizes/alignment
//! are fixed so headers, section data and RVAs all agree in the written file.

use crate::errors::{DumpError, Result};
use crate::image::MAX_IMAGE_SIZE;
use crate::pe::{
    self, DIR_BOUND_IMPORT, DIR_SECURITY, IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA,
    IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE, PeInfo, SECTION_HEADER_SIZE,
    align_up, is_power_of_two_in, write_u16, write_u32,
};
use crate::sys::PAGE_SIZE;

pub const MAX_SECTIONS: usize = 96;
const MAX_AUTO_SECTIONS: usize = 90;

pub struct SectionRebuildInfo {
    pub before: usize,
    pub after: usize,
    pub derived: bool,
    pub notes: Vec<String>,
}

#[derive(Clone)]
struct SectionOut {
    name: [u8; 8],
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    characteristics: u32,
    original_characteristics: u32,
}

fn derive_from_pages(page_prot: &[u32]) -> Vec<SectionOut> {
    let mut out: Vec<SectionOut> = Vec::new();
    let mut index = 1usize; // page 0 holds the PE headers
    while index < page_prot.len() {
        let prot = page_prot[index];
        if prot == 0 {
            index += 1;
            continue;
        }
        let start = index;
        while index < page_prot.len() && page_prot[index] == prot {
            index += 1;
        }
        let span = ((index - start) * PAGE_SIZE) as u32;
        let va = (start * PAGE_SIZE) as u32;
        let mut name = [0u8; 8];
        let label = format!(".m{:03}", out.len());
        name[..label.len()].copy_from_slice(label.as_bytes());
        out.push(SectionOut {
            name,
            virtual_size: span,
            virtual_address: va,
            size_of_raw_data: 0,
            characteristics: 0,
            original_characteristics: 0,
        });
    }

    while out.len() > MAX_AUTO_SECTIONS {
        let Some(last) = out.pop() else { break };
        if let Some(prev) = out.last_mut() {
            let end = last.virtual_address.saturating_add(last.virtual_size);
            prev.virtual_size = end.saturating_sub(prev.virtual_address);
        }
    }
    out
}

fn protection_flags(protect: u32) -> (bool, bool, bool) {
    let readable = matches!(protect, 0x02 | 0x04 | 0x08 | 0x20 | 0x40 | 0x80);
    let writable = matches!(protect, 0x04 | 0x08 | 0x40 | 0x80);
    let executable = matches!(protect, 0x10 | 0x20 | 0x40 | 0x80);
    (readable, writable, executable)
}

fn derive_characteristics(page_prot: &[u32], va: usize, span: usize, original: u32) -> u32 {
    let first = va / PAGE_SIZE;
    let last = (va + span).div_ceil(PAGE_SIZE).min(page_prot.len());
    let (mut any_commit, mut read, mut write, mut execute) = (false, false, false, false);
    for &prot in page_prot.get(first..last).unwrap_or(&[]) {
        if prot == 0 {
            continue;
        }
        any_commit = true;
        let (r, w, x) = protection_flags(prot);
        read |= r;
        write |= w;
        execute |= x;
    }
    if !any_commit {
        return original;
    }
    let mut flags = 0u32;
    if execute {
        flags |= IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    }
    if read {
        flags |= IMAGE_SCN_MEM_READ;
    }
    if write {
        flags |= IMAGE_SCN_MEM_WRITE;
    }
    if !execute || write {
        flags |= IMAGE_SCN_CNT_INITIALIZED_DATA;
    }
    if flags == 0 {
        flags = if original != 0 {
            original
        } else {
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ
        };
    }
    flags
}

/// Rebuilds section headers and image layout in place. Leaves one header slot
/// free at the end of the section table for the import section.
pub fn rebuild_sections(
    buf: &mut Vec<u8>,
    page_prot: &[u32],
    auto_sections: bool,
    keep_characteristics: bool,
    notes: &mut Vec<String>,
) -> Result<SectionRebuildInfo> {
    let info = PeInfo::parse(buf)?;
    let before = info.number_of_sections;
    let header_sections = info.sections(buf);
    let derived = header_sections.is_empty() || auto_sections;
    if derived && !header_sections.is_empty() {
        notes.push("--auto-sections: deriving sections from page protections".into());
    } else if derived {
        notes.push("no section table in headers; deriving sections from page protections".into());
    }

    let mut out: Vec<SectionOut> = if derived {
        derive_from_pages(page_prot)
    } else {
        header_sections
            .into_iter()
            .map(|s| SectionOut {
                name: s.name,
                virtual_size: s.virtual_size,
                virtual_address: s.virtual_address,
                size_of_raw_data: s.size_of_raw_data,
                characteristics: s.characteristics,
                original_characteristics: s.characteristics,
            })
            .collect()
    };

    if out.is_empty() {
        return Err(DumpError::InvalidPe(
            "no usable sections in headers or memory map".into(),
        ));
    }

    // Valid section alignment: power of two, 0x200..0x10000. Auto sections are page aligned.
    let section_alignment = if derived {
        0x1000u32
    } else if is_power_of_two_in(info.section_alignment, 0x200, 0x10000) {
        info.section_alignment
    } else {
        0x1000
    };
    let file_alignment = section_alignment.min(0x1000);
    let file_align = file_alignment as usize;
    let sect_align = section_alignment as usize;

    // Make sure one extra header slot fits for the import section.
    let slots_for_headers = (out.len() + 1).min(MAX_SECTIONS);
    let reserved_header_end = info
        .section_table
        .checked_add(slots_for_headers.saturating_mul(SECTION_HEADER_SIZE))
        .ok_or_else(|| DumpError::InvalidPe("header overflow".into()))?;
    let size_of_headers = align_up(reserved_header_end, file_align)
        .ok_or_else(|| DumpError::InvalidPe("header alignment overflow".into()))?
        as u32;

    // Drop sections that would overlap headers or lie outside the dumped image.
    let image_len = buf.len();
    out.retain(|s| {
        let va = s.virtual_address as usize;
        va >= size_of_headers as usize && va < image_len
    });
    if out.is_empty() {
        return Err(DumpError::InvalidPe(
            "every section lies outside the dumped image".into(),
        ));
    }
    if out.len() > MAX_SECTIONS - 1 {
        return Err(DumpError::Unsupported(format!(
            "{} sections exceeds the {MAX_SECTIONS}-section PE limit with import slot",
            out.len()
        )));
    }

    let mut size_of_code = 0u64;
    let mut size_of_init = 0u64;
    for section in &mut out {
        let va = section.virtual_address as usize;
        let available = image_len - va;
        let requested = (section.virtual_size as usize).max(section.size_of_raw_data as usize);
        let span = requested.max(1).min(available);
        let raw = align_up(span, file_align)
            .ok_or_else(|| DumpError::InvalidPe("section size overflow".into()))?;
        section.virtual_size = span as u32;
        section.size_of_raw_data = raw as u32;
        let chars = if keep_characteristics && section.original_characteristics != 0 {
            section.original_characteristics
        } else {
            derive_characteristics(page_prot, va, span, section.original_characteristics)
        };
        section.characteristics = chars;
        if chars & IMAGE_SCN_CNT_CODE != 0 {
            size_of_code += raw as u64;
        } else if chars & IMAGE_SCN_CNT_INITIALIZED_DATA != 0 {
            size_of_init += raw as u64;
        }
    }

    let max_section_end = out
        .iter()
        .map(|s| s.virtual_address as usize + s.size_of_raw_data as usize)
        .max()
        .unwrap_or(0);
    let base_end = image_len.max(info.size_of_image as usize);
    let size_of_image = align_up(max_section_end.max(base_end), sect_align)
        .ok_or(DumpError::ImageTooLarge(max_section_end))?;
    if size_of_image > MAX_IMAGE_SIZE {
        return Err(DumpError::ImageTooLarge(size_of_image));
    }
    if buf.len() < size_of_image {
        buf.resize(size_of_image, 0);
    }

    let opt = info.optional_offset;
    let nt = info.nt_offset;
    if size_of_image > u32::MAX as usize {
        return Err(DumpError::ImageTooLarge(size_of_image));
    }
    let _ = write_u32(buf, opt + 32, section_alignment);
    let _ = write_u32(buf, opt + 36, file_alignment);
    let _ = write_u32(buf, opt + 56, size_of_image as u32);
    let _ = write_u32(buf, opt + 60, size_of_headers);
    let _ = write_u32(buf, opt + 4, size_of_code.min(u32::MAX as u64) as u32);
    let _ = write_u32(buf, opt + 8, size_of_init.min(u32::MAX as u64) as u32);
    let _ = write_u32(buf, opt + 12, 0);
    let _ = write_u32(buf, opt + 64, 0); // checksum
    let _ = write_u16(buf, nt + 4 + 2, out.len() as u16);

    // Clear the old table (including the reserved slot) before writing fresh entries.
    let clear_end = info
        .section_table
        .saturating_add(slots_for_headers.saturating_mul(SECTION_HEADER_SIZE))
        .min(buf.len());
    if let Some(range) = buf.get_mut(info.section_table..clear_end) {
        range.fill(0);
    }
    for (index, section) in out.iter().enumerate() {
        let base = info.section_table + index * SECTION_HEADER_SIZE;
        let Some(slot) = buf.get_mut(base..base + SECTION_HEADER_SIZE) else {
            return Err(DumpError::InvalidPe(
                "section table write out of bounds".into(),
            ));
        };
        slot.fill(0);
        slot[0..8].copy_from_slice(&section.name);
        slot[8..12].copy_from_slice(&section.virtual_size.to_le_bytes());
        slot[12..16].copy_from_slice(&section.virtual_address.to_le_bytes());
        slot[16..20].copy_from_slice(&section.size_of_raw_data.to_le_bytes());
        slot[20..24].copy_from_slice(&section.virtual_address.to_le_bytes()); // raw == RVA
        slot[36..40].copy_from_slice(&section.characteristics.to_le_bytes());
    }

    let _ = info.set_data_directory(buf, DIR_SECURITY, 0, 0);
    let _ = info.set_data_directory(buf, DIR_BOUND_IMPORT, 0, 0);
    let _ = pe::write_u32(buf, opt + 64, 0);

    Ok(SectionRebuildInfo {
        before,
        after: out.len(),
        derived,
        notes: Vec::new(),
    })
}
