//! `bnsdat.manifest.json`: written next to the files by `extract`, read by `repack`, so a
//! repacked archive keeps each entry's flags and form (binary XML vs raw), the header padding
//! and the key it was opened with.

use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub const FILE_NAME: &str = "bnsdat.manifest.json";
const FORMAT: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// Stored as-is.
    Raw,
    /// `LMXBOSLB` in the archive (extracted as text XML unless `--raw-xml`).
    BinaryXml,
    /// `TADBOSLB` table data (decoded tables, if any, sit in `<name without .bin>\`).
    Table,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub name: String,
    pub kind: EntryKind,
    pub compressed: bool,
    pub encrypted: bool,
    /// Document name stored inside binary XML (the build tool's source path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xml_source: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    /// File name of the archive this was extracted from.
    pub archive: String,
    /// AES key (hex) the archive was opened with, and where it came from.
    pub key: String,
    pub key_source: String,
    pub table_compressed: bool,
    pub table_encrypted: bool,
    /// The archive header's 190 padding bytes (hex).
    pub header_padding: String,
    pub entries: Vec<ManifestEntry>,
}

impl Manifest {
    pub fn new(archive: String, key: String, key_source: String, table_compressed: bool, table_encrypted: bool, padding: &[u8]) -> Self {
        Self {
            format: FORMAT,
            archive,
            key,
            key_source,
            table_compressed,
            table_encrypted,
            header_padding: padding.iter().map(|b| format!("{b:02x}")).collect(),
            entries: Vec::new(),
        }
    }

    pub fn load(dir: &Path) -> Result<Option<Self>> {
        let path = dir.join(FILE_NAME);
        if !path.exists() {
            return Ok(None);
        }
        let text = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        let m: Self = serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        anyhow::ensure!(m.format == FORMAT, "{}: unsupported manifest format {}", path.display(), m.format);
        Ok(Some(m))
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        let path = dir.join(FILE_NAME);
        let text = serde_json::to_string_pretty(self)?;
        std::fs::write(&path, text).with_context(|| format!("writing {}", path.display()))
    }

    pub fn padding_bytes(&self) -> Option<Vec<u8>> {
        let h = &self.header_padding;
        (0..h.len()).step_by(2).map(|i| u8::from_str_radix(h.get(i..i + 2)?, 16).ok()).collect()
    }
}
