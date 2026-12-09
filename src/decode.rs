//! Schema-driven conversion of TADBOSLB records into XML, one file per table.
//!
//! Field layouts follow `DrElReaderImpl::read*` in the PDB build (see `DrAttrType`).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Write;

use anyhow::Result;
use rayon::prelude::*;
use rustc_hash::FxHashMap;

use crate::datafile::{Batch, Record, TableBlob, batches, for_each_in_batch};
use crate::schema::{AttrDef, FastDefault, Schema, TableDef};

pub(crate) mod ty {
    pub const INT8: u8 = 1;
    pub const INT16: u8 = 2;
    pub const INT32: u8 = 3;
    pub const INT64: u8 = 4;
    pub const FLOAT32: u8 = 5;
    pub const BOOL: u8 = 6;
    pub const STR: u8 = 7;
    pub const SEQ: u8 = 8;
    pub const SEQ16: u8 = 9;
    pub const REF: u8 = 10;
    pub const TREF: u8 = 11;
    pub const SUB: u8 = 12;
    pub const VECTOR16: u8 = 14;
    pub const VECTOR32: u8 = 15;
    pub const ICOLOR: u8 = 16;
    pub const FCOLOR: u8 = 17;
    pub const BOX: u8 = 18;
    pub const PROP_SEQ: u8 = 23;
    pub const PROP_FIELD: u8 = 24;
    pub const NATIVE: u8 = 26;
    pub const ICON: u8 = 28;
    pub const ASSET: u8 = 32;
    /// Newer than the PDB build's enum; a byte-sized sequence (e.g. `publisher`).
    pub const SEQ_EX: u8 = 33;
}

pub struct Ctx<'s> {
    pub tables_by_type: HashMap<i16, &'s TableDef>,
    /// (table type, key) -> alias
    pub aliases: FxHashMap<(i16, u64), &'s str>,
    /// Emit fields that are zero / empty too.
    pub all_fields: bool,
    /// Table type of `icontexture` (ICON fields reference it).
    pub icon_table: Option<i16>,
}

pub(crate) fn is_seq(t: u8) -> bool {
    matches!(t, ty::SEQ | ty::SEQ16 | ty::PROP_SEQ | ty::PROP_FIELD | ty::SEQ_EX)
}

/// True when `format_raw` renders this attribute as a plain integer.
pub(crate) fn formats_as_int(t: u8, size: u16) -> bool {
    match t {
        ty::INT8 | ty::INT16 | ty::INT32 | ty::INT64 => true,
        ty::FLOAT32 | ty::BOOL | ty::STR | ty::ASSET | ty::REF | ty::TREF | ty::SUB | ty::VECTOR16
        | ty::VECTOR32 | ty::ICOLOR | ty::FCOLOR | ty::BOX | ty::ICON | ty::NATIVE => false,
        t if is_seq(t) => false,
        _ => matches!(size, 1 | 2 | 4 | 8),
    }
}

pub(crate) fn normalize_default(d: &str) -> &str {
    match d {
        "true" => "y",
        "false" => "n",
        d => d,
    }
}

/// Precomputes each attribute's `FastDefault`. Every shortcut is conservative: it only ever
/// says "this is the default" when `is_default` on the formatted value would agree.
pub fn prepare(schema: &mut Schema) {
    let all = schema.tables.iter_mut().flat_map(|t| t.els.iter_mut()).flat_map(|e| {
        e.attrs.iter_mut().chain(e.subs.iter_mut().flat_map(|s| s.attrs.iter_mut()))
    });
    for a in all {
        a.fast_default = fast_default_for(a);
    }
}

fn fast_default_for(a: &AttrDef) -> FastDefault {
    let pointer_like = matches!(a.ty, ty::STR | ty::ASSET | ty::NATIVE);
    let Some(d) = a.default.as_deref() else {
        return match a.ty {
            ty::STR | ty::ASSET => FastDefault::EmptyStr,
            ty::NATIVE => FastDefault::EmptyNative,
            _ => FastDefault::Zero,
        };
    };
    let d = normalize_default(d);
    let num = d.parse::<f64>().ok();
    if pointer_like {
        return FastDefault::Unknown;
    }
    if formats_as_int(a.ty, a.size) {
        return num.map_or(FastDefault::Unknown, FastDefault::Int);
    }
    match a.ty {
        // Only values whose shortest decimal form is exact (dyadic, <= 10 fraction bits).
        ty::FLOAT32 => match num {
            Some(y) if (y * 1024.0).fract() == 0.0 && (y as f32) as f64 == y => FastDefault::Float(y),
            _ => FastDefault::Unknown,
        },
        ty::BOOL => match d {
            "y" => FastDefault::BoolNonZero,
            "n" => FastDefault::BoolZero,
            _ => FastDefault::Unknown,
        },
        t if is_seq(t) => {
            // Indices inside the name list format to their name (or number if unnamed);
            // indices past it format to the number itself.
            let names = a.seq.len() as u64;
            let mut idx: Vec<u64> = (0..names)
                .filter(|&i| {
                    let s = seq_name(a, i);
                    s.eq_ignore_ascii_case(d)
                        || matches!((s.parse::<f64>(), num), (Ok(x), Some(y)) if x == y)
                })
                .collect();
            if let Some(y) = num {
                if y >= names as f64 && y.fract() == 0.0 && y < u64::MAX as f64 {
                    idx.push(y as u64);
                }
            }
            FastDefault::SeqIdx(idx)
        }
        _ => FastDefault::Unknown,
    }
}

/// Cheap check on the raw bytes; `true` means the field is certainly at its default.
fn fast_is_default(a: &AttrDef, v: &[u8], strings: &[u8]) -> bool {
    match &a.fast_default {
        FastDefault::Unknown => false,
        FastDefault::Zero => v.iter().all(|&x| x == 0),
        FastDefault::EmptyStr => {
            v.len() == 8
                && strings.get(le_uint(v) as usize..).is_none_or(|s| s.len() < 2 || s[..2] == [0, 0])
        }
        FastDefault::EmptyNative => {
            v.len() == 12 && {
                let len = u32::from_le_bytes(v[0..4].try_into().unwrap()) as usize;
                let off = le_uint(&v[4..12]) as usize;
                len % 2 == 0 && strings.get(off..off + len).is_some_and(|b| b.iter().all(|&x| x == 0))
            }
        }
        FastDefault::Int(y) => le_int(v) as f64 == *y,
        FastDefault::Float(y) => v.len() == 4 && f32::from_le_bytes(v.try_into().unwrap()) as f64 == *y,
        FastDefault::BoolNonZero => v.iter().any(|&x| x != 0),
        FastDefault::BoolZero => v.iter().all(|&x| x == 0),
        FastDefault::SeqIdx(idx) => idx.contains(&le_uint(v)),
    }
}

impl Ctx<'_> {
    fn table_name(&self, ty: i16) -> Option<&str> {
        self.tables_by_type.get(&ty).map(|t| t.name.as_str())
    }

    fn ref_str(&self, table: i16, key: u64) -> String {
        if let Some(a) = self.aliases.get(&(table, key)) {
            return a.to_string();
        }
        let (id, variant) = (key as u32, (key >> 32) as u32);
        if variant == 0 { id.to_string() } else { format!("{id}.{variant}") }
    }
}

pub(crate) fn le_int(b: &[u8]) -> i64 {
    match b.len() {
        1 => b[0] as i8 as i64,
        2 => i16::from_le_bytes([b[0], b[1]]) as i64,
        4 => i32::from_le_bytes(b.try_into().unwrap()) as i64,
        8 => i64::from_le_bytes(b.try_into().unwrap()),
        _ => b.iter().rev().fold(0i64, |a, &x| (a << 8) | x as i64),
    }
}

pub(crate) fn le_uint(b: &[u8]) -> u64 {
    b.iter().rev().fold(0u64, |a, &x| (a << 8) | x as u64)
}

fn wstr_at(buf: &[u8], off: usize) -> Option<String> {
    let s = buf.get(off..)?;
    let units: Vec<u16> = s
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    Some(String::from_utf16_lossy(&units))
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

pub(crate) fn seq_name(a: &AttrDef, idx: u64) -> String {
    match a.seq.get(idx as usize) {
        Some(Some(n)) => n.clone(),
        _ => idx.to_string(),
    }
}

/// True when a formatted value equals the attribute's schema default (`DrAttrDef::defvalue`),
/// which the original XML leaves out. Attributes without a default default to zero/empty.
fn is_default(a: &AttrDef, v: &[u8], s: &str) -> bool {
    // String-like fields store an offset; offset 0 is a real string, so judge by the text.
    let pointer_like = matches!(a.ty, ty::STR | ty::ASSET | ty::NATIVE);
    let Some(d) = a.default.as_deref() else {
        return s.is_empty() || (!pointer_like && v.iter().all(|&x| x == 0));
    };
    let d = normalize_default(d);
    if s.eq_ignore_ascii_case(d) {
        return true;
    }
    matches!((s.parse::<f64>(), d.parse::<f64>()), (Ok(x), Ok(y)) if x == y)
}

/// Formats one field value; `None` means "omit" (equal to the default, unless forced).
fn format_value(ctx: &Ctx, a: &AttrDef, v: &[u8], strings: &[u8]) -> Option<String> {
    let s = format_raw(ctx, a, v, strings);
    if !ctx.all_fields && !a.key && is_default(a, v, &s) {
        return None;
    }
    Some(s)
}

fn format_raw(ctx: &Ctx, a: &AttrDef, v: &[u8], strings: &[u8]) -> String {
    let zero = v.iter().all(|&x| x == 0);
    let f32_at = |o: usize| f32::from_le_bytes(v[o..o + 4].try_into().unwrap());
    let i16_at = |o: usize| i16::from_le_bytes([v[o], v[o + 1]]);
    let i32_at = |o: usize| i32::from_le_bytes(v[o..o + 4].try_into().unwrap());
    match (a.ty, v.len()) {
        (ty::INT8 | ty::INT16 | ty::INT32 | ty::INT64, _) => le_int(v).to_string(),
        (ty::FLOAT32, 4) => f32_at(0).to_string(),
        (ty::BOOL, _) => if zero { "n" } else { "y" }.to_string(),
        (ty::STR | ty::ASSET, 8) => wstr_at(strings, le_uint(v) as usize).unwrap_or_default(),
        (t, _) if is_seq(t) => seq_name(a, le_uint(v)),
        (ty::REF, 8) => ctx.ref_str(a.reftable, le_uint(v)),
        (ty::TREF, 12) => {
            let t = i16_at(0);
            let key = le_uint(&v[4..12]);
            match ctx.table_name(t) {
                Some(tn) => format!("{tn}:{}", ctx.ref_str(t, key)),
                None => format!("{t}:{key}"),
            }
        }
        (ty::SUB, 2) => {
            let idx = i16_at(0);
            ctx.tables_by_type
                .get(&a.reftable)
                .and_then(|t| t.els.get(1))
                .and_then(|e| e.subs.get(idx as usize))
                .and_then(|s| s.name.clone())
                .unwrap_or_else(|| idx.to_string())
        }
        (ty::VECTOR16, 6) => format!("{},{},{}", i16_at(0), i16_at(2), i16_at(4)),
        (ty::VECTOR32, 12) => format!("{},{},{}", i32_at(0), i32_at(4), i32_at(8)),
        (ty::ICOLOR, 3) => format!("{},{},{}", v[0], v[1], v[2]),
        (ty::FCOLOR, 12) => format!("{},{},{}", f32_at(0), f32_at(4), f32_at(8)),
        (ty::BOX, 12) => (0..6).map(|i| i16_at(2 * i).to_string()).collect::<Vec<_>>().join(","),
        (ty::ICON, 12) => {
            let key = le_uint(&v[0..8]);
            let idx = i16_at(8);
            let icon = match ctx.icon_table {
                Some(t) => ctx.ref_str(t, key),
                None => key.to_string(),
            };
            format!("{icon},{idx}")
        }
        (ty::NATIVE, 12) => {
            let len = u32::from_le_bytes(v[0..4].try_into().unwrap()) as usize;
            let off = le_uint(&v[4..12]) as usize;
            match strings.get(off..off + len) {
                // The only NATIVE fields (text.text, ...) hold UTF-16 text.
                Some(b) if len % 2 == 0 => {
                    let units: Vec<u16> =
                        b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                    String::from_utf16_lossy(&units).trim_end_matches('\0').to_string()
                }
                Some(b) => hex(b),
                None => format!("native:{len}@{off}"),
            }
        }
        // Remaining scalar kinds (angle, msec, distance, velocity, times, version...) are ints.
        (_, 1 | 2 | 4 | 8) => le_int(v).to_string(),
        _ => hex(v),
    }
}

fn xml_escape(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            '\t' => out.push_str("&#9;"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "&#{};", c as u32);
            }
            c => out.push(c),
        }
    }
}

fn write_attrs(ctx: &Ctx, attrs: &[AttrDef], rec: &Record, line: &mut String) {
    for a in attrs {
        if a.deprecated || a.size == 0 {
            continue;
        }
        let Some(name) = a.name.as_deref() else { continue };
        let n = a.repeat.max(1) as usize;
        for j in 0..n {
            let off = a.offset as usize + a.size as usize * j;
            let Some(v) = rec.el.get(off..off + a.size as usize) else { continue };
            if !ctx.all_fields && !a.key && fast_is_default(a, v, rec.strings) {
                continue;
            }
            let Some(val) = format_value(ctx, a, v, rec.strings) else { continue };
            line.push(' ');
            line.push_str(name);
            if n > 1 {
                let _ = write!(line, "-{}", j + 1);
            }
            line.push_str("=\"");
            xml_escape(&val, line);
            line.push('"');
        }
    }
}

/// Plain records per batch; cached tables use one batch per zlib chunk.
const RECORDS_PER_BATCH: usize = 512;
/// Batches formatted in parallel before being written out (bounds memory per table).
const BATCHES_PER_WINDOW: usize = 128;

/// Writes one table as XML. Returns the number of records written.
///
/// The table is split into batches that are formatted in parallel a window at a time and
/// written in order, so output is identical to a sequential pass.
pub fn write_table(ctx: &Ctx, def: &TableDef, blob: &TableBlob, out: &mut impl Write) -> Result<u64> {
    writeln!(out, "<?xml version=\"1.0\" encoding=\"utf-8\"?>")?;
    writeln!(out, "<table type=\"{}\" version=\"{}.{}\">", def.name, blob.major, blob.minor)?;
    let all = batches(blob, RECORDS_PER_BATCH)?;
    let mut n = 0u64;
    let mut in_variants = false;
    for window in all.chunks(BATCHES_PER_WINDOW) {
        let parts: Vec<Result<(String, u64)>> =
            window.par_iter().map(|b| format_batch(ctx, def, b)).collect();
        for (batch, part) in window.iter().zip(parts) {
            let (text, count) = part?;
            if batch.is_variant() && !in_variants {
                in_variants = true;
                writeln!(out, "  <!-- publisher-specific override records (variant section) -->")?;
            }
            out.write_all(text.as_bytes())?;
            n += count;
        }
    }
    writeln!(out, "</table>")?;
    Ok(n)
}

fn format_batch(ctx: &Ctx, def: &TableDef, batch: &Batch) -> Result<(String, u64)> {
    let mut line = String::new();
    let mut n = 0u64;
    for_each_in_batch(batch, |rec| {
        format_record(ctx, def, &rec, &mut line);
        n += 1;
        Ok(())
    })?;
    Ok((line, n))
}

/// Appends one record as an XML line (`  <record .../>` + newline).
pub(crate) fn format_record(ctx: &Ctx, def: &TableDef, rec: &Record, line: &mut String) {
    let el = def.els.get(rec.ty() as usize);
    let el_name = el.and_then(|e| e.name.as_deref()).unwrap_or("record");
    let _ = write!(line, "  <{el_name}");
    if let Some(el) = el {
        let sub = usize::try_from(rec.subtype()).ok().and_then(|i| el.subs.get(i));
        if let Some(sub) = sub {
            line.push_str(" type=\"");
            xml_escape(sub.name.as_deref().unwrap_or(""), line);
            line.push('"');
        }
        write_attrs(ctx, &el.attrs, rec, line);
        if let Some(sub) = sub {
            write_attrs(ctx, &sub.attrs, rec, line);
        }
    }
    line.push_str("/>\n");
}
