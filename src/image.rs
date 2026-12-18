//! Target image acquisition: header probing, template loading and page-aware reads.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::errors::{DumpError, Result};
use crate::pe::PeInfo;
use crate::sys::{
    self, MEM_COMMIT, OwnedHandle, PAGE_GUARD, PAGE_NOACCESS, PAGE_PROTECT_MASK, PAGE_SIZE,
};

pub const MAX_IMAGE_SIZE: usize = 1024 * 1024 * 1024;
const HEADER_PROBE_SIZE: usize = 0x1000;
const TEMPLATE_READ_LIMIT: usize = 0x1_0000;
const READ_CHUNK: usize = 1024 * 1024;

/// Header bytes plus parsed view.
pub struct HeaderImage {
    pub bytes: Vec<u8>,
    pub info: PeInfo,
}

/// Validates a parsed header for dumping: image size non-zero, aligned range and under cap.
pub fn parse_candidate(bytes: &[u8], label: &str) -> Option<PeInfo> {
    let info = PeInfo::parse(bytes).ok()?;
    let size = info.size_of_image as usize;
    if !(PAGE_SIZE..=MAX_IMAGE_SIZE).contains(&size) {
        return None;
    }
    if info.header_end() > bytes.len() {
        return None;
    }
    let _ = label;
    Some(info)
}

/// Reads the first page of the module. Returns `None` when the target blocks the read.
pub fn read_header_probe(process: &OwnedHandle, base: u64) -> Option<Vec<u8>> {
    let mut probe = vec![0u8; HEADER_PROBE_SIZE];
    if sys::read_memory(process, base, &mut probe) {
        Some(probe)
    } else {
        None
    }
}

/// Loads headers from on-disk PE file. Only the first 64 KiB are read.
pub fn load_template(path: &Path) -> Result<HeaderImage> {
    let mut file = File::open(path)?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(TEMPLATE_READ_LIMIT as u64)
        .read_to_end(&mut bytes)?;
    let info = parse_candidate(&bytes, "template").ok_or_else(|| {
        DumpError::InvalidPe(format!("{} is not a valid PE template", path.display()))
    })?;
    Ok(HeaderImage { bytes, info })
}

/// Bytes of header to copy from a template: from DOS header through the section table.
pub fn template_copy_len(info: &PeInfo, available: usize) -> usize {
    let end = info.header_end();
    let aligned = crate::pe::align_up(end, 0x200).unwrap_or(end);
    aligned.min(available)
}

/// Result of reading the target image.
pub struct MemoryImage {
    pub bytes: Vec<u8>,
    /// Protection byte (`protect & 0xFF`) per 4 KiB page, 0 when not committed.
    pub page_prot: Vec<u32>,
    pub read_bytes: usize,
    pub skipped_bytes: usize,
    pub notes: Vec<String>,
}

fn readable_protection(protect: u32) -> bool {
    let base = protect & PAGE_PROTECT_MASK;
    matches!(base, 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x40 | 0x80)
}

/// Reads `[base, base + size)` into a zero-initialised buffer. Guard/no-access pages
/// are skipped so the target is never faulted; the dump keeps zeros there.
pub fn read_image(process: &OwnedHandle, base: u64, size: usize) -> Result<MemoryImage> {
    if size == 0 || size > MAX_IMAGE_SIZE {
        return Err(DumpError::ImageTooLarge(size));
    }
    let mut bytes: Vec<u8> = Vec::new();
    bytes
        .try_reserve_exact(size)
        .map_err(|_| DumpError::ImageTooLarge(size))?;
    bytes.resize(size, 0);

    let page_count = size.div_ceil(PAGE_SIZE);
    let mut page_prot = vec![0u32; page_count];
    let mut read_bytes = 0usize;
    let mut skipped_bytes = 0usize;
    let mut notes = Vec::new();
    let end = base
        .checked_add(size as u64)
        .ok_or_else(|| DumpError::InvalidArgs("module range overflow".into()))?;

    let mut address = base;
    let mut failed_queries = 0usize;
    while address < end {
        let Some(region) = sys::query_region(process, address) else {
            let remaining = (end - address) as usize;
            skipped_bytes += remaining;
            notes.push(format!(
                "VirtualQueryEx failed at 0x{address:X}; {remaining} bytes zero-filled"
            ));
            break;
        };
        if region.size == 0 {
            break;
        }
        let region_end = region.base.saturating_add(region.size as u64);
        let clip_end = region_end.min(end);
        if clip_end <= address {
            failed_queries += 1;
            if failed_queries > 8 {
                break;
            }
            address = address.saturating_add(PAGE_SIZE as u64);
            continue;
        }
        let len = (clip_end - address) as usize;
        let offset = (address - base) as usize;

        if region.state == MEM_COMMIT && region.protect != 0 {
            let first_page = (offset / PAGE_SIZE).min(page_prot.len());
            let last_page = ((offset + len).div_ceil(PAGE_SIZE)).min(page_prot.len());
            let prot = region.protect & PAGE_PROTECT_MASK;
            for slot in &mut page_prot[first_page..last_page] {
                *slot = prot;
            }
        }

        let guard = region.protect & PAGE_GUARD != 0;
        let base_prot = region.protect & PAGE_PROTECT_MASK;
        let readable = region.state == MEM_COMMIT
            && !guard
            && base_prot != PAGE_NOACCESS
            && readable_protection(region.protect);

        if readable {
            let mut position = 0usize;
            while position < len {
                let chunk = READ_CHUNK.min(len - position);
                let dst = &mut bytes[offset + position..offset + position + chunk];
                if sys::read_memory(process, address + position as u64, dst) {
                    read_bytes += chunk;
                } else {
                    // Isolate the unreadable page(s) instead of dropping the whole chunk.
                    let mut inner = 0usize;
                    while inner < chunk {
                        let page_len = PAGE_SIZE.min(chunk - inner);
                        let page_dst = &mut dst[inner..inner + page_len];
                        if sys::read_memory(process, address + (position + inner) as u64, page_dst)
                        {
                            read_bytes += page_len;
                        } else {
                            skipped_bytes += page_len;
                        }
                        inner += page_len;
                    }
                }
                position += chunk;
            }
        } else {
            skipped_bytes += len;
        }
        address = clip_end;
    }

    if skipped_bytes > 0 {
        notes.push(format!(
            "skipped 0x{skipped_bytes:X} bytes (guard/no-access/uncommitted pages zero-filled)"
        ));
    }
    Ok(MemoryImage {
        bytes,
        page_prot,
        read_bytes,
        skipped_bytes,
        notes,
    })
}
