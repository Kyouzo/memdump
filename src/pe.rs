//! Bounds-checked PE32/PE32+ header reader and header field helpers.

use crate::errors::{DumpError, Result};

pub const DOS_SIGNATURE: u16 = 0x5A4D;
pub const NT_SIGNATURE: u32 = 0x0000_4550;
pub const OPTIONAL_MAGIC_PE32: u16 = 0x010B;
pub const OPTIONAL_MAGIC_PE32_PLUS: u16 = 0x020B;

pub const FILE_HEADER_SIZE: usize = 20;
pub const SECTION_HEADER_SIZE: usize = 40;
pub const DATA_DIRECTORY_SIZE: usize = 8;
pub const MAX_DATA_DIRECTORIES: usize = 16;

pub const DIR_EXPORT: usize = 0;
pub const DIR_IMPORT: usize = 1;
pub const DIR_SECURITY: usize = 4;
pub const DIR_BOUND_IMPORT: usize = 11;
pub const DIR_IAT: usize = 12;

pub const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
pub const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeKind {
    Pe32,
    Pe32Plus,
}

impl PeKind {
    pub fn pointer_size(self) -> usize {
        match self {
            PeKind::Pe32 => 4,
            PeKind::Pe32Plus => 8,
        }
    }

    pub fn ordinal_flag(self) -> u64 {
        match self {
            PeKind::Pe32 => 0x8000_0000,
            PeKind::Pe32Plus => 0x8000_0000_0000_0000,
        }
    }

    pub fn data_directory_offset(self) -> usize {
        match self {
            PeKind::Pe32 => 96,
            PeKind::Pe32Plus => 112,
        }
    }

    pub fn data_directory_count_offset(self) -> usize {
        match self {
            PeKind::Pe32 => 92,
            PeKind::Pe32Plus => 108,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            PeKind::Pe32 => "PE32",
            PeKind::Pe32Plus => "PE32+",
        }
    }
}

/// Read helpers. All return `None` when the requested range is outside `data`.
pub fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

pub fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

pub fn read_u64(data: &[u8], offset: usize) -> Option<u64> {
    let bytes = data.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

pub fn write_u16(data: &mut [u8], offset: usize, value: u16) -> bool {
    let Some(slot) = data.get_mut(offset..offset.saturating_add(2)) else {
        return false;
    };
    slot.copy_from_slice(&value.to_le_bytes());
    true
}

pub fn write_u32(data: &mut [u8], offset: usize, value: u32) -> bool {
    let Some(slot) = data.get_mut(offset..offset.saturating_add(4)) else {
        return false;
    };
    slot.copy_from_slice(&value.to_le_bytes());
    true
}

pub fn write_u64(data: &mut [u8], offset: usize, value: u64) -> bool {
    let Some(slot) = data.get_mut(offset..offset.saturating_add(8)) else {
        return false;
    };
    slot.copy_from_slice(&value.to_le_bytes());
    true
}

pub fn align_up(value: usize, alignment: usize) -> Option<usize> {
    if alignment == 0 || !alignment.is_power_of_two() {
        return None;
    }
    Some(value.checked_add(alignment - 1)? & !(alignment - 1))
}

pub fn is_power_of_two_in(value: u32, low: u32, high: u32) -> bool {
    value.is_power_of_two() && value >= low && value <= high
}

/// Parsed view of the PE headers inside a byte buffer (file image or memory image).
#[derive(Debug, Clone, Copy)]
pub struct PeInfo {
    pub kind: PeKind,
    pub nt_offset: usize,
    pub optional_offset: usize,
    pub section_table: usize,
    pub number_of_sections: usize,
    pub size_of_optional_header: usize,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub address_of_entry_point: u32,
    pub image_base: u64,
    pub number_of_rva_and_sizes: u32,
}

#[derive(Debug, Clone)]
pub struct SectionHeader {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub characteristics: u32,
}

impl SectionHeader {
    pub fn name_string(&self) -> String {
        let end = self
            .name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.name.len());
        String::from_utf8_lossy(&self.name[..end]).into_owned()
    }
}

impl PeInfo {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if read_u16(data, 0) != Some(DOS_SIGNATURE) {
            return Err(DumpError::InvalidPe("missing MZ signature".into()));
        }
        let e_lfanew = read_u32(data, 0x3C)
            .ok_or_else(|| DumpError::InvalidPe("truncated DOS header".into()))?
            as usize;
        if !(0x40..=0x10_0000).contains(&e_lfanew) {
            return Err(DumpError::InvalidPe(format!("bad e_lfanew 0x{e_lfanew:X}")));
        }
        if read_u32(data, e_lfanew) != Some(NT_SIGNATURE) {
            return Err(DumpError::InvalidPe("missing PE signature".into()));
        }
        let file_header = e_lfanew + 4;
        let number_of_sections = read_u16(data, file_header + 2)
            .ok_or_else(|| DumpError::InvalidPe("truncated file header".into()))?
            as usize;
        let size_of_optional_header = read_u16(data, file_header + 16)
            .ok_or_else(|| DumpError::InvalidPe("truncated file header".into()))?
            as usize;
        let optional_offset = file_header + FILE_HEADER_SIZE;
        let magic = read_u16(data, optional_offset)
            .ok_or_else(|| DumpError::InvalidPe("truncated optional header".into()))?;
        let kind = match magic {
            OPTIONAL_MAGIC_PE32 => PeKind::Pe32,
            OPTIONAL_MAGIC_PE32_PLUS => PeKind::Pe32Plus,
            other => {
                return Err(DumpError::InvalidPe(format!(
                    "unknown optional header magic 0x{other:X}"
                )));
            }
        };
        let min_optional = kind.data_directory_offset();
        if size_of_optional_header < min_optional {
            return Err(DumpError::InvalidPe("optional header too small".into()));
        }
        let opt_end = optional_offset
            .checked_add(size_of_optional_header)
            .ok_or_else(|| DumpError::InvalidPe("optional header overflow".into()))?;
        if opt_end > data.len() {
            return Err(DumpError::InvalidPe("truncated optional header".into()));
        }
        if number_of_sections > 256 {
            return Err(DumpError::InvalidPe(format!(
                "unreasonable section count {number_of_sections}"
            )));
        }
        let section_table = opt_end;
        let table_end = section_table
            .checked_add(number_of_sections.saturating_mul(SECTION_HEADER_SIZE))
            .ok_or_else(|| DumpError::InvalidPe("section table overflow".into()))?;
        if table_end > data.len() {
            return Err(DumpError::InvalidPe("section table outside buffer".into()));
        }

        let size_of_image = read_u32(data, optional_offset + 56).unwrap_or(0);
        let size_of_headers = read_u32(data, optional_offset + 60).unwrap_or(0);
        let section_alignment = read_u32(data, optional_offset + 32).unwrap_or(0);
        let file_alignment = read_u32(data, optional_offset + 36).unwrap_or(0);
        let address_of_entry_point = read_u32(data, optional_offset + 16).unwrap_or(0);
        let image_base = match kind {
            PeKind::Pe32 => read_u32(data, optional_offset + 28).unwrap_or(0) as u64,
            PeKind::Pe32Plus => read_u64(data, optional_offset + 24).unwrap_or(0),
        };
        let number_of_rva_and_sizes =
            read_u32(data, optional_offset + kind.data_directory_count_offset()).unwrap_or(0);

        Ok(Self {
            kind,
            nt_offset: e_lfanew,
            optional_offset,
            section_table,
            number_of_sections,
            size_of_optional_header,
            size_of_image,
            size_of_headers,
            section_alignment,
            file_alignment,
            address_of_entry_point,
            image_base,
            number_of_rva_and_sizes,
        })
    }

    /// End of the section table in bytes.
    pub fn header_end(&self) -> usize {
        self.section_table + self.number_of_sections * SECTION_HEADER_SIZE
    }

    pub fn pointer_size(&self) -> usize {
        self.kind.pointer_size()
    }

    pub fn section_offset(&self, index: usize) -> Option<usize> {
        if index >= self.number_of_sections {
            return None;
        }
        Some(self.section_table + index * SECTION_HEADER_SIZE)
    }

    pub fn section(&self, data: &[u8], index: usize) -> Option<SectionHeader> {
        let base = self.section_offset(index)?;
        let raw = data.get(base..base + SECTION_HEADER_SIZE)?;
        let mut name = [0u8; 8];
        name.copy_from_slice(&raw[0..8]);
        Some(SectionHeader {
            name,
            virtual_size: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            virtual_address: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            size_of_raw_data: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            pointer_to_raw_data: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            characteristics: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }

    pub fn sections(&self, data: &[u8]) -> Vec<SectionHeader> {
        (0..self.number_of_sections)
            .filter_map(|index| self.section(data, index))
            .collect()
    }

    /// Number of data directories that physically fit in the optional header.
    fn physical_directory_count(&self) -> usize {
        let dir_offset = self.kind.data_directory_offset();
        if self.size_of_optional_header <= dir_offset {
            return 0;
        }
        ((self.size_of_optional_header - dir_offset) / DATA_DIRECTORY_SIZE)
            .min(MAX_DATA_DIRECTORIES)
    }

    /// Number of data directory entries declared and backed by header bytes.
    pub fn directory_count(&self, data: &[u8]) -> usize {
        self.physical_directory_count()
            .min(self.number_of_rva_and_sizes as usize)
            .min(
                read_u32(
                    data,
                    self.optional_offset + self.kind.data_directory_count_offset(),
                )
                .unwrap_or(0) as usize,
            )
    }

    pub fn data_directory(&self, data: &[u8], index: usize) -> Option<(u32, u32)> {
        if index >= self.directory_count(data) {
            return None;
        }
        let offset =
            self.optional_offset + self.kind.data_directory_offset() + index * DATA_DIRECTORY_SIZE;
        let rva = read_u32(data, offset)?;
        let size = read_u32(data, offset + 4)?;
        Some((rva, size))
    }

    /// Makes sure directories up to index 13 can be written when header space allows.
    pub fn prepare_data_directories(&self, data: &mut [u8]) -> usize {
        let physical = self.physical_directory_count();
        let count_offset = self.optional_offset + self.kind.data_directory_count_offset();
        let declared = read_u32(data, count_offset).unwrap_or(0) as usize;
        let count = physical.min(declared).min(MAX_DATA_DIRECTORIES);
        if count < MAX_DATA_DIRECTORIES
            && physical >= MAX_DATA_DIRECTORIES
            && declared < MAX_DATA_DIRECTORIES
        {
            let _ = write_u32(data, count_offset, MAX_DATA_DIRECTORIES as u32);
            return physical.min(MAX_DATA_DIRECTORIES);
        }
        count
    }

    pub fn set_data_directory(&self, data: &mut [u8], index: usize, rva: u32, size: u32) -> bool {
        let count = self.prepare_data_directories(data);
        if index >= count {
            return false;
        }
        let offset =
            self.optional_offset + self.kind.data_directory_offset() + index * DATA_DIRECTORY_SIZE;
        write_u32(data, offset, rva) && write_u32(data, offset + 4, size)
    }

    pub fn set_entry_point(&self, data: &mut [u8], rva: u32) -> bool {
        write_u32(data, self.optional_offset + 16, rva)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_garbage() {
        assert!(PeInfo::parse(&[0u8; 64]).is_err());
        assert!(PeInfo::parse(b"MZ").is_err());
    }

    #[test]
    fn align_up_works() {
        assert_eq!(align_up(0, 0x1000), Some(0));
        assert_eq!(align_up(1, 0x1000), Some(0x1000));
        assert_eq!(align_up(0x1000, 0x1000), Some(0x1000));
        assert_eq!(align_up(5, 0), None);
    }
}
