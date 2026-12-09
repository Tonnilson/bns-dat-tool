//! Table schema (`Data::TableDefs`): read straight from an unpacked client exe (see `exe.rs`)
//! or from a JSON file previously saved with `schema` / `datafile --save-schema`.

use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct Schema {
    pub module: String,
    /// Address of the `Data::TableDefs` array the schema was read from.
    #[serde(default)]
    pub tabledefs: String,
    /// AES key for the .dat archives, read from `PackEnc::Initialize` in the same exe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_key: Option<PackKey>,
    pub tables: Vec<TableDef>,
}

/// The archive key and the constants it was derived from
/// (`key[i] = bytes[i & 3] ^ (dwords[i & 3] >> (i % 24))`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackKey {
    /// AES-128 key, hex.
    pub key: String,
    pub dwords: [u32; 4],
    pub bytes: [u8; 4],
    /// Where the constants and the derivation code were found (virtual addresses).
    pub dwords_at: String,
    pub bytes_at: String,
    pub code: String,
}

impl PackKey {
    /// The 16-byte key, checked against the constants it claims to come from.
    pub fn key_bytes(&self) -> Result<[u8; 16]> {
        let derived = crate::archive::derive_key_from(&self.dwords, &self.bytes);
        let parsed = crate::archive::parse_key(&self.key)?;
        anyhow::ensure!(parsed == derived, "schema pack_key does not match its constants");
        Ok(derived)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TableDef {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: i16,
    pub major: i16,
    pub minor: i16,
    #[serde(default)]
    pub maxid: u64,
    pub autokey: bool,
    #[serde(default)]
    pub module: i32,
    pub els: Vec<ElDef>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ElDef {
    pub name: Option<String>,
    #[serde(rename = "type")]
    pub ty: u8,
    #[serde(default)]
    pub size: u16,
    #[serde(default)]
    pub keyoffset: u16,
    #[serde(default)]
    pub attrs: Vec<AttrDef>,
    #[serde(default)]
    pub subs: Vec<SubDef>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SubDef {
    pub name: Option<String>,
    #[serde(default)]
    pub size: u16,
    pub attrs: Vec<AttrDef>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AttrDef {
    pub name: Option<String>,
    #[serde(rename = "type")]
    pub ty: u8,
    pub key: bool,
    pub repeat: i8,
    #[serde(default)]
    pub required: u8,
    /// `DrAttrDef::defvalue` as written in the schema ("0", "n", "none", ...).
    pub default: Option<String>,
    #[serde(default)]
    pub min: i64,
    #[serde(default)]
    pub max: i64,
    pub offset: u16,
    pub size: u16,
    pub seq: Vec<Option<String>>,
    pub reftable: i16,
    #[serde(default)]
    pub refel: i8,
    pub deprecated: bool,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub dynamic: bool,
    /// Precomputed by `decode::prepare` so default fields can be skipped without formatting.
    #[serde(skip)]
    pub fast_default: FastDefault,
}

/// How to recognise an attribute's default value from its raw bytes.
#[derive(Debug, Default, Clone)]
pub enum FastDefault {
    /// No shortcut; format the value and compare.
    #[default]
    Unknown,
    /// No default: all-zero bytes.
    Zero,
    /// String/asset field with no default: an empty string.
    EmptyStr,
    /// NATIVE field with no default: empty or all-NUL text.
    EmptyNative,
    /// Integer-formatted field whose default parses to this number.
    Int(f64),
    /// Float field whose default is this (exactly printable) value.
    Float(f64),
    /// Bool default "y" (non-zero) / "n" (zero).
    BoolNonZero,
    BoolZero,
    /// Sequence field: raw indices that format to the default.
    SeqIdx(Vec<u64>),
}

impl Schema {
    /// Loads a schema from JSON, or extracts it when `path` is a PE executable.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        if bytes.starts_with(b"MZ") {
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            return crate::exe::schema_from_exe(&bytes, &name)
                .with_context(|| format!("reading schema from {}", path.display()));
        }
        serde_json::from_slice(&bytes).context("parsing schema JSON")
    }

    pub fn by_type(&self) -> HashMap<i16, &TableDef> {
        self.tables.iter().map(|t| (t.ty, t)).collect()
    }
}
