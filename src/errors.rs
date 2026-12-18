//! Error type shared by the library and the CLI.

use std::fmt;
use std::path::PathBuf;

#[derive(Debug)]
pub enum DumpError {
    Io(std::io::Error),
    Win32 { call: &'static str, code: u32 },
    InvalidArgs(String),
    InvalidPe(String),
    NoProcess(String),
    NoModule(String),
    ImageTooLarge(usize),
    OutputExists(PathBuf),
    Unsupported(String),
}

impl fmt::Display for DumpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DumpError::Io(error) => write!(f, "I/O error: {error}"),
            DumpError::Win32 { call, code } => write!(f, "{call} failed (Win32 error {code})"),
            DumpError::InvalidArgs(message) => write!(f, "invalid arguments: {message}"),
            DumpError::InvalidPe(message) => write!(f, "invalid PE: {message}"),
            DumpError::NoProcess(message) => write!(f, "process not found: {message}"),
            DumpError::NoModule(message) => write!(f, "module not found: {message}"),
            DumpError::ImageTooLarge(size) => {
                write!(f, "image size 0x{size:X} exceeds the supported maximum")
            }
            DumpError::OutputExists(path) => {
                write!(
                    f,
                    "output already exists: {} (pass --force)",
                    path.display()
                )
            }
            DumpError::Unsupported(message) => write!(f, "unsupported: {message}"),
        }
    }
}

impl std::error::Error for DumpError {}

impl From<std::io::Error> for DumpError {
    fn from(error: std::io::Error) -> Self {
        DumpError::Io(error)
    }
}

pub type Result<T> = std::result::Result<T, DumpError>;
