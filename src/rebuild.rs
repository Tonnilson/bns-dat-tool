//! Rebuilds a `TADBOSLB` table file (`datafile64.bin`, `localfile64.bin`) from its decoded
//! table XML: the inverse of `decode`, applied as a patch over the original file.
//!
//! - A table whose XML is byte-identical to what the decoder writes for the original keeps its
//!   original bytes.
//! - In a changed table, records are matched to the original (multi-key tables by key; auto-key
//!   tables by position, since their key *is* the position). Unchanged records keep their bytes;
//!   in edited records only the attributes that changed are re-encoded (a removed attribute is
//!   reset to its schema default); new records are built from the schema defaults.
//! - New strings are appended to the table's string buffer (cached tables: after the record in
//!   its chunk block), so untouched offsets stay valid.
//! - Cached tables are re-chunked with the client's rule (sorted by key; a record joins the
//!   current chunk while the chunk stays below 0x4000 bytes); unchanged chunks keep their original
//!   compressed bytes. NEO variant sections are rebuilt (tags in first-appearance order, keys
//!   sorted, entries per key sorted by tag).
//! - Record aliases (`alias` attribute) feed the global alias map; when they change the alias trie
//!   is rebuilt (one node per token; the client's lookup accepts any sorted, contiguous layout).
//!
//! Every record written for a changed table is decoded again and compared with the XML it came
//! from, so encoder mistakes fail the rebuild instead of producing a bad file.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use flate2::write::ZlibEncoder;
use flate2::{Compression, Decompress, FlushDecompress, Status};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

use crate::datafile::{self, DataFile, Record, TableBlob};
use crate::decode::{self, Ctx, ty};

/// Phase timings on stderr when `BNS_TIMING` is set.
fn timing() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("BNS_TIMING").is_some())
}

macro_rules! phase {
    ($t:expr, $($a:tt)*) => {
        if timing() {
            eprintln!("[timing] {:>8.0}ms {}", $t.elapsed().as_secs_f64() * 1000.0, format!($($a)*));
        }
    };
}
use crate::schema::{AttrDef, ElDef, TableDef};

/// A cached chunk stays below this many raw bytes (client `DrCacheData` default, 0x4000). Some
/// tables use a larger power of two (localized `text`: 0x8000); see `chunk_limit`.
const CHUNK_LIMIT: usize = 0x4000;

/// The chunk size limit a table was built with: the smallest power of two (at least 0x4000)
/// above its largest multi-record chunk.
fn chunk_limit(chunks: &[OrigChunk]) -> usize {
    let largest = chunks.iter().filter(|c| c.count > 1).map(|c| c.raw_size).max().unwrap_or(0);
    let mut limit = CHUNK_LIMIT;
    while limit <= largest {
        limit *= 2;
    }
    limit
}
const VARIANT_MARKER: &str = "publisher-specific override records";

// ---------------------------------------------------------------------------------------------
// Table XML

/// One record element from a table XML file.
#[derive(Debug, Clone)]
pub struct XRec<'a> {
    pub el: &'a str,
    pub attrs: Vec<(&'a str, Cow<'a, str>)>,
    pub variant: bool,
    /// The tag's text as written: equal text means an unchanged record.
    pub src: Option<&'a str>,
}

impl XRec<'_> {
    fn get(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| *k == name).map(|(_, v)| &**v)
    }
}

/// `b` as a slice of `xml`, when it points into it (quick-xml borrows from a `&str` source).
fn within<'a>(xml: &'a str, b: &[u8]) -> Option<&'a str> {
    let start = (b.as_ptr() as usize).checked_sub(xml.as_ptr() as usize)?;
    xml.get(start..start.checked_add(b.len())?)
}

/// Parses a table XML file: `(table type name, version, records)`.
pub fn parse_table_xml(xml: &str) -> Result<(String, String, Vec<XRec<'_>>)> {
    use quick_xml::events::{BytesStart, Event};
    let attrs = |e: &BytesStart| -> Result<Vec<(&str, Cow<str>)>> {
        let mut out = Vec::new();
        for a in e.attributes().with_checks(false) {
            let a = a?;
            let k = within(xml, a.key.as_ref()).context("attribute name outside the source")?;
            let v = match a.unescape_value()? {
                Cow::Borrowed(v) => within(xml, v.as_bytes()).map_or_else(|| Cow::Owned(v.to_string()), Cow::Borrowed),
                Cow::Owned(v) => Cow::Owned(v),
            };
            out.push((k, v));
        }
        Ok(out)
    };
    let mut r = quick_xml::Reader::from_str(xml);
    r.config_mut().trim_text(true);
    let (mut depth, mut variant) = (0usize, false);
    let (mut name, mut version) = (String::new(), String::new());
    let mut recs = Vec::new();
    loop {
        let ev = r.read_event().with_context(|| format!("XML error at byte {}", r.buffer_position()))?;
        let (start, empty) = match &ev {
            Event::Start(e) => (Some(e), false),
            Event::Empty(e) => (Some(e), true),
            _ => (None, false),
        };
        if let Some(e) = start {
            if depth == 0 {
                for (k, v) in attrs(e)? {
                    match k {
                        "type" => name = v.into_owned(),
                        "version" => version = v.into_owned(),
                        _ => {}
                    }
                }
            } else if depth == 1 {
                let el = within(xml, e.name().as_ref()).context("element name outside the source")?;
                recs.push(XRec { el, attrs: attrs(e)?, variant, src: within(xml, e) });
            }
            if !empty {
                depth += 1;
            }
            continue;
        }
        match ev {
            Event::End(_) => depth = depth.saturating_sub(1),
            Event::Comment(c) => {
                if depth == 1 && String::from_utf8_lossy(&c).contains(VARIANT_MARKER) {
                    variant = true;
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    ensure!(!name.is_empty(), "no <table type=...> element");
    Ok((name, version, recs))
}

// ---------------------------------------------------------------------------------------------
// Value encoding (inverse of decode::format_raw)

/// Lookups needed to turn XML values back into bytes.
pub struct EncCtx<'s> {
    pub by_type: HashMap<i16, &'s TableDef>,
    pub by_name: HashMap<&'s str, &'s TableDef>,
    /// "table:alias" (lowercase) -> key
    pub alias_fwd: FxHashMap<&'s str, u64>,
    /// Aliases added by this rebuild (new or renamed records), so other tables can refer to them.
    pub added_fwd: HashMap<String, u64>,
    pub icon_table: Option<i16>,
}

impl EncCtx<'_> {
    fn ref_key(&self, table: i16, v: &str) -> Result<u64> {
        if let Some(t) = self.by_type.get(&table) {
            let full = format!("{}:{}", t.name, v.to_ascii_lowercase());
            if let Some(&k) = self.alias_fwd.get(full.as_str()).or_else(|| self.added_fwd.get(&full)) {
                return Ok(k);
            }
        }
        // Decoder fallback: "id" or "id.variant".
        let (id, var) = v.split_once('.').unwrap_or((v, "0"));
        match (id.trim().parse::<u32>(), var.trim().parse::<u32>()) {
            (Ok(id), Ok(var)) => Ok(u64::from(id) | (u64::from(var) << 32)),
            _ => {
                let tn = self.by_type.get(&table).map(|t| t.name.as_str()).unwrap_or("?");
                bail!("unknown {tn} alias {v:?} (aliases of a local data file need --aliases-from)")
            }
        }
    }
}

/// Appends strings to a buffer whose offsets start at `base`.
pub struct Sink {
    pub buf: Vec<u8>,
    pub base: usize,
}

impl Sink {
    fn new(base: usize) -> Self {
        Self { buf: Vec::new(), base }
    }
    fn push(&mut self, data: &[u8]) -> u64 {
        if (self.base + self.buf.len()) % 2 == 1 {
            self.buf.push(0);
        }
        let off = self.base + self.buf.len();
        self.buf.extend_from_slice(data);
        off as u64
    }
    fn push_wstr(&mut self, s: &str) -> u64 {
        let mut b: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        b.extend_from_slice(&[0, 0]);
        self.push(&b)
    }
}

fn parse_i64(v: &str) -> Result<i64> {
    let v = v.trim();
    if let Ok(x) = v.parse::<i64>() {
        return Ok(x);
    }
    match v.parse::<f64>() {
        Ok(f) if f.fract() == 0.0 && f.abs() < 9.2e18 => Ok(f as i64),
        _ => bail!("{v:?} is not an integer"),
    }
}

fn put_int(out: &mut [u8], x: i64) -> Result<()> {
    let n = out.len();
    if n < 8 {
        let bits = 8 * n as u32;
        let (min, max) = (-(1i64 << (bits - 1)), (1i64 << bits) - 1);
        ensure!(x >= min && x <= max, "{x} does not fit in {n} bytes");
    }
    out.copy_from_slice(&x.to_le_bytes()[..n]);
    Ok(())
}

fn list<T: std::str::FromStr>(v: &str, n: usize) -> Result<Vec<T>> {
    let parts: Vec<&str> = v.split(',').map(str::trim).collect();
    ensure!(parts.len() == n, "expected {n} comma-separated values, got {v:?}");
    parts.iter().map(|p| p.parse::<T>().map_err(|_| anyhow::anyhow!("bad number {p:?} in {v:?}"))).collect()
}

fn unhex(v: &str) -> Result<Vec<u8>> {
    let v = v.trim();
    ensure!(v.len() % 2 == 0, "odd-length hex {v:?}");
    (0..v.len()).step_by(2).map(|i| u8::from_str_radix(&v[i..i + 2], 16).context("bad hex")).collect()
}

/// Encodes one value into its field bytes (`out` is exactly `a.size` long).
fn encode_value(enc: &EncCtx, a: &AttrDef, v: &str, out: &mut [u8], sink: &mut Sink) -> Result<()> {
    let n = out.len();
    match (a.ty, n) {
        (t, _) if decode::formats_as_int(t, a.size) => put_int(out, parse_i64(v)?)?,
        (ty::FLOAT32, 4) => out.copy_from_slice(&v.trim().parse::<f32>().context("not a float")?.to_le_bytes()),
        (ty::BOOL, _) => {
            let b = match v.trim().to_ascii_lowercase().as_str() {
                "y" | "true" | "1" => 1,
                "n" | "false" | "0" | "" => 0,
                o => bail!("{o:?} is not y/n"),
            };
            out.fill(0);
            out[0] = b;
        }
        (ty::STR | ty::ASSET, 8) => out.copy_from_slice(&sink.push_wstr(v).to_le_bytes()),
        (t, _) if decode::is_seq(t) => {
            let idx = a
                .seq
                .iter()
                .position(|s| s.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(v.trim())))
                .map(|i| i as i64);
            let idx = match idx {
                Some(i) => i,
                None => parse_i64(v).with_context(|| format!("{v:?} is not one of {:?}", a.seq))?,
            };
            put_int(out, idx)?;
        }
        (ty::REF, 8) => out.copy_from_slice(&enc.ref_key(a.reftable, v)?.to_le_bytes()),
        (ty::TREF, 12) => {
            let (tn, rest) = v.split_once(':').context("expected table:value")?;
            let t = match enc.by_name.get(tn) {
                Some(t) => t.ty,
                None => tn.parse::<i16>().with_context(|| format!("unknown table {tn:?}"))?,
            };
            out.fill(0);
            out[0..2].copy_from_slice(&t.to_le_bytes());
            out[4..12].copy_from_slice(&enc.ref_key(t, rest)?.to_le_bytes());
        }
        (ty::SUB, 2) => {
            let idx = enc
                .by_type
                .get(&a.reftable)
                .and_then(|t| t.els.get(1))
                .and_then(|e| e.subs.iter().position(|s| s.name.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(v.trim()))));
            let idx = match idx {
                Some(i) => i as i64,
                None => parse_i64(v)?,
            };
            put_int(out, idx)?;
        }
        (ty::VECTOR16, 6) => {
            for (i, x) in list::<i16>(v, 3)?.into_iter().enumerate() {
                out[2 * i..2 * i + 2].copy_from_slice(&x.to_le_bytes());
            }
        }
        (ty::VECTOR32, 12) => {
            for (i, x) in list::<i32>(v, 3)?.into_iter().enumerate() {
                out[4 * i..4 * i + 4].copy_from_slice(&x.to_le_bytes());
            }
        }
        (ty::ICOLOR, 3) => out.copy_from_slice(&list::<u8>(v, 3)?),
        (ty::FCOLOR, 12) => {
            for (i, x) in list::<f32>(v, 3)?.into_iter().enumerate() {
                out[4 * i..4 * i + 4].copy_from_slice(&x.to_le_bytes());
            }
        }
        (ty::BOX, 12) => {
            for (i, x) in list::<i16>(v, 6)?.into_iter().enumerate() {
                out[2 * i..2 * i + 2].copy_from_slice(&x.to_le_bytes());
            }
        }
        (ty::ICON, 12) => {
            let (alias, idx) = v.rsplit_once(',').context("expected icon,index")?;
            let key = match enc.icon_table {
                Some(t) => enc.ref_key(t, alias)?,
                None => alias.trim().parse::<u64>().context("bad icon key")?,
            };
            out.fill(0);
            out[0..8].copy_from_slice(&key.to_le_bytes());
            out[8..10].copy_from_slice(&idx.trim().parse::<i16>().context("bad icon index")?.to_le_bytes());
        }
        (ty::NATIVE, 12) => {
            // UTF-16 text with its terminator; length in bytes.
            let mut b: Vec<u8> = v.encode_utf16().flat_map(u16::to_le_bytes).collect();
            b.extend_from_slice(&[0, 0]);
            let len = u32::try_from(b.len()).context("text too long")?;
            let off = sink.push(&b);
            out[0..4].copy_from_slice(&len.to_le_bytes());
            out[4..12].copy_from_slice(&off.to_le_bytes());
        }
        (_, 1 | 2 | 4 | 8) => put_int(out, parse_i64(v)?)?,
        _ => {
            let b = unhex(v)?;
            ensure!(b.len() == n, "expected {n} bytes of hex");
            out.copy_from_slice(&b);
        }
    }
    Ok(())
}

/// Writes an attribute's default value (`DrAttrDef::defvalue`; zero/empty when it has none).
fn encode_default(enc: &EncCtx, a: &AttrDef, out: &mut [u8], sink: &mut Sink) -> Result<()> {
    match a.default.as_deref() {
        Some(d) => encode_value(enc, a, decode::normalize_default(d), out, sink),
        None => match a.ty {
            ty::STR | ty::ASSET => encode_value(enc, a, "", out, sink),
            _ => {
                out.fill(0);
                Ok(())
            }
        },
    }
}

/// True when two formatted values of an attribute mean the same thing. Strings compare exactly;
/// names (enums, aliases) ignore case and numbers ignore formatting.
fn same_value_for(attr: &AttrDef, a: &str, b: &str) -> bool {
    if matches!(attr.ty, ty::STR | ty::ASSET | ty::NATIVE) {
        return a == b;
    }
    same_value(a, b)
}

/// `same_value_for`, plus references compare by the record they resolve to (a record can have
/// several aliases).
fn same_attr(enc: &EncCtx, attr: &AttrDef, a: &str, b: &str) -> bool {
    if same_value_for(attr, a, b) {
        return true;
    }
    if !matches!(attr.ty, ty::REF | ty::TREF | ty::ICON) {
        return false;
    }
    let bytes = |v: &str| {
        let mut out = vec![0u8; attr.size as usize];
        encode_value(enc, attr, v, &mut out, &mut Sink::new(0)).ok().map(|_| out)
    };
    matches!((bytes(a), bytes(b)), (Some(x), Some(y)) if x == y)
}

fn same_value(a: &str, b: &str) -> bool {
    if a == b || a.eq_ignore_ascii_case(b) {
        return true;
    }
    let nums = |s: &str| s.split(',').map(|p| p.trim().parse::<f64>()).collect::<Result<Vec<_>, _>>();
    matches!((nums(a), nums(b)), (Ok(x), Ok(y)) if x == y)
}

/// The text the decoder prints for an attribute at its default (what an omitted attribute means).
fn default_text(a: &AttrDef) -> String {
    match a.default.as_deref() {
        Some(d) => decode::normalize_default(d).to_string(),
        None if decode::is_seq(a.ty) => decode::seq_name(a, 0),
        None if a.ty == ty::BOOL => "n".into(),
        None if matches!(a.ty, ty::STR | ty::ASSET | ty::NATIVE) => String::new(),
        None => "0".into(),
    }
}

// ---------------------------------------------------------------------------------------------
// Records

/// Name -> (attribute, repeat index) for one element (+ subtype).
struct AttrIndex<'s> {
    attrs: Vec<&'s AttrDef>,
    names: HashMap<String, (usize, usize)>,
    /// Key fields and `publisher` (what identifies a record), by name.
    id_slots: Vec<(String, (usize, usize))>,
}

impl<'s> AttrIndex<'s> {
    fn new(el: &'s ElDef, sub: Option<usize>) -> Self {
        let mut attrs: Vec<&AttrDef> = el.attrs.iter().collect();
        if let Some(s) = sub.and_then(|i| el.subs.get(i)) {
            attrs.extend(s.attrs.iter());
        }
        let mut names = HashMap::new();
        for (i, a) in attrs.iter().enumerate() {
            if a.deprecated || a.size == 0 {
                continue;
            }
            let Some(name) = a.name.as_deref() else { continue };
            let n = a.repeat.max(1) as usize;
            for j in 0..n {
                let key = if n > 1 { format!("{name}-{}", j + 1) } else { name.to_string() };
                names.entry(key).or_insert((i, j));
            }
        }
        let mut id_slots: Vec<(String, (usize, usize))> = names
            .iter()
            .filter(|(_, (i, _))| attrs[*i].key || attrs[*i].name.as_deref() == Some("publisher"))
            .map(|(n, s)| (n.clone(), *s))
            .collect();
        id_slots.sort_by_key(|(_, s)| *s);
        Self { attrs, names, id_slots }
    }

    fn slot(&self, i: usize, j: usize) -> std::ops::Range<usize> {
        let a = self.attrs[i];
        let off = a.offset as usize + a.size as usize * j;
        off..off + a.size as usize
    }
}

/// Per-table cache of attribute indexes, keyed by (element, subtype).
struct Indexes<'s> {
    def: &'s TableDef,
    map: std::cell::RefCell<HashMap<(usize, Option<usize>), std::rc::Rc<AttrIndex<'s>>>>,
}

impl<'s> Indexes<'s> {
    fn new(def: &'s TableDef) -> Self {
        Self { def, map: Default::default() }
    }
    fn get(&self, el: usize, sub: Option<usize>) -> std::rc::Rc<AttrIndex<'s>> {
        self.map
            .borrow_mut()
            .entry((el, sub))
            .or_insert_with(|| std::rc::Rc::new(AttrIndex::new(&self.def.els[el], sub)))
            .clone()
    }
}

/// Element index and subtype index of an XML record; returns the attributes without `type`
/// when it named the subtype.
type XAttr<'x> = (&'x str, Cow<'x, str>);

fn resolve_el<'x>(def: &TableDef, x: &'x XRec<'x>) -> Result<(usize, Option<usize>, Vec<&'x XAttr<'x>>)> {
    let el_idx = def
        .els
        .iter()
        .position(|e| e.name.as_deref() == Some(x.el))
        .with_context(|| format!("<{}> is not an element of table {}", x.el, def.name))?;
    let el = &def.els[el_idx];
    let mut rest: Vec<&XAttr> = x.attrs.iter().collect();
    let mut sub = None;
    if !el.subs.is_empty() {
        if let Some(p) = rest.iter().position(|(k, _)| *k == "type") {
            let v = &rest[p].1;
            sub = Some(
                el.subs
                    .iter()
                    .position(|s| s.name.as_deref() == Some(&**v))
                    .with_context(|| format!("unknown {} type {v:?}", def.name))?,
            );
            rest.remove(p);
        }
    }
    Ok((el_idx, sub, rest))
}

/// Builds or patches one record. `base` is the original record and its decoded attributes.
fn build_record(
    enc: &EncCtx,
    def: &TableDef,
    ix: &Indexes,
    x: &XRec,
    base: Option<(&[u8], &XRec)>,
    sink: &mut Sink,
) -> Result<Vec<u8>> {
    let (el_idx, sub, user) = resolve_el(def, x)?;
    let el = &def.els[el_idx];
    let idx = ix.get(el_idx, sub);
    let user: HashMap<&str, &str> = user.iter().map(|(k, v)| (*k, &**v)).collect();
    for k in user.keys() {
        ensure!(idx.names.contains_key(*k), "{} has no attribute {k:?}", def.name);
    }

    // Patch in place when the element and subtype are unchanged.
    if let Some((bytes, orig)) = base {
        let (oel, osub, orig_attrs) = resolve_el(def, orig)?;
        if oel == el_idx && osub == sub {
            let orig: HashMap<&str, &str> = orig_attrs.iter().map(|(k, v)| (*k, &**v)).collect();
            let mut buf = bytes.to_vec();
            for (name, &(i, j)) in &idx.names {
                let a = idx.attrs[i];
                let (u, o) = (user.get(name.as_str()), orig.get(name.as_str()));
                let unchanged = match (u, o) {
                    (Some(u), Some(o)) => same_attr(enc, a, u, o),
                    (None, None) => true,
                    (Some(v), None) | (None, Some(v)) => same_attr(enc, a, v, &default_text(a)),
                };
                if unchanged {
                    continue;
                }
                let r = idx.slot(i, j);
                ensure!(r.end <= buf.len(), "{}: field {name} outside the record", def.name);
                match u {
                    Some(v) => encode_value(enc, a, v, &mut buf[r], sink),
                    None => encode_default(enc, a, &mut buf[r], sink),
                }
                .with_context(|| format!("{}.{name} = {:?}", def.name, u.copied().unwrap_or("<default>")))?;
            }
            return Ok(buf);
        }
    }

    // New record: defaults, then the XML values.
    let size = match sub {
        Some(s) => el.subs[s].size,
        None => el.size,
    } as usize;
    ensure!(size >= 6, "{}: element {} has no body", def.name, x.el);
    let mut buf = vec![0u8; size];
    buf[0] = el_idx as u8;
    buf[2..4].copy_from_slice(&sub.map_or(-1i16, |s| s as i16).to_le_bytes());
    buf[4..6].copy_from_slice(&(size as u16).to_le_bytes());
    let mut slots: Vec<(&String, &(usize, usize))> = idx.names.iter().collect();
    slots.sort_by_key(|(_, (i, j))| (*i, *j));
    for (name, &(i, j)) in slots {
        let a = idx.attrs[i];
        let r = idx.slot(i, j);
        ensure!(r.end <= size, "{}: field {name} outside the record", def.name);
        match user.get(name.as_str()) {
            Some(v) => encode_value(enc, a, v, &mut buf[r], sink),
            None => encode_default(enc, a, &mut buf[r], sink),
        }
        .with_context(|| format!("{}.{name}", def.name))?;
    }
    Ok(buf)
}

/// Multi-key record key (u64 at the element's key offset).
fn record_key(def: &TableDef, rec: &[u8]) -> Result<u64> {
    let el = def.els.get(rec[0] as usize).context("bad element type")?;
    let o = el.keyoffset as usize;
    Ok(u64::from_le_bytes(rec.get(o..o + 8).context("key outside record")?.try_into().unwrap()))
}

/// `publisher` value of a variant record.
fn record_tag(def: &TableDef, rec: &[u8]) -> Result<u8> {
    let el = def.els.get(rec[0] as usize).context("bad element type")?;
    let a = el.attrs.iter().find(|a| a.name.as_deref() == Some("publisher")).context("variant records need a publisher field")?;
    rec.get(a.offset as usize).copied().context("publisher outside record")
}

// ---------------------------------------------------------------------------------------------
// Original table layout

/// A record of a cached table, located without keeping its chunk inflated.
struct CachedRec {
    chunk: usize,
    off: usize,
    size: usize,
    /// Bytes between this record and the next one in the chunk (its strings).
    tail: usize,
    /// Multi-key: the stored key; auto-key: the 1-based position.
    key: u64,
}

struct OrigChunk<'a> {
    start: u64,
    end: u64,
    z: &'a [u8],
    raw_size: usize,
    /// The chunk's whole serialized form, reused when its records are unchanged.
    bytes: &'a [u8],
    /// Index of its first record in `recs`, and how many it holds.
    first: usize,
    count: usize,
}

enum Layout<'a> {
    Plain { lowmem: u8, slots: Vec<(&'a [u8], bool)>, extra: &'a [u8] },
    Cached { id_offset: u16, chunks: Vec<OrigChunk<'a>>, recs: Vec<CachedRec> },
}

struct Variants<'a> {
    recs: Vec<&'a [u8]>,
    extra: &'a [u8],
}

fn u16_(b: &[u8], o: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(b.get(o..o + 2).context("truncated")?.try_into().unwrap()))
}
fn u32_(b: &[u8], o: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(b.get(o..o + 4).context("truncated")?.try_into().unwrap()))
}
fn u64_(b: &[u8], o: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(b.get(o..o + 8).context("truncated")?.try_into().unwrap()))
}

fn inflate(z: &[u8], size: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(size);
    let mut d = Decompress::new(true);
    match d.decompress_vec(z, &mut out, FlushDecompress::Finish)? {
        Status::StreamEnd => Ok(out),
        s => bail!("zlib stream incomplete ({s:?})"),
    }
}

fn deflate(data: &[u8]) -> Result<Vec<u8>> {
    use std::io::Write;
    let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
    z.write_all(data)?;
    Ok(z.finish()?)
}

fn split_records(b: &[u8], count: usize) -> Result<Vec<&[u8]>> {
    let (mut q, mut out) = (0usize, Vec::with_capacity(count));
    for i in 0..count {
        let size = u16_(b, q + 4).with_context(|| format!("record {i}"))? as usize;
        ensure!(size >= 6 && q + size <= b.len(), "record {i} past end");
        out.push(&b[q..q + size]);
        q += size;
    }
    ensure!(q == b.len(), "records end at {q:#x} of {:#x}", b.len());
    Ok(out)
}

fn parse_layout<'a>(def: &TableDef, blob: &TableBlob<'a>) -> Result<(Layout<'a>, Option<Variants<'a>>, usize)> {
    let b = blob.body;
    let (layout, mut p) = if b[0] == 0 {
        let (count, p) = match blob.kind {
            1 => ((u64_(b, 1)? as usize).saturating_sub(1), 9),
            2 => (u32_(b, 1)? as usize, 5),
            k => bail!("unknown table kind {k}"),
        };
        let ts = u32_(b, p)? as usize;
        let es = u32_(b, p + 4)? as usize;
        let lowmem = b[p + 8];
        let at = p + 9;
        let recs = split_records(b.get(at..at + ts).context("records past end")?, count)?;
        let extra = b.get(at + ts..at + ts + es).context("extra past end")?;
        let slots = recs.into_iter().map(|r| (r, r[0] == 0xFF)).collect();
        (Layout::Plain { lowmem, slots, extra }, at + ts + es)
    } else {
        // Locate the chunks, then inflate them in parallel only to read record positions and keys.
        let cc = u32_(b, 1)? as usize;
        let id_offset = u16_(b, 5)?;
        let mut p = 7usize;
        let mut heads = Vec::with_capacity(cc); // (start, end, z, raw size, offsets, whole bytes)
        for c in 0..cc {
            let start = u64_(b, p)?;
            let end = u64_(b, p + 8)?;
            let zs = u16_(b, p + 16)? as usize;
            let z = b.get(p + 18..p + 18 + zs).with_context(|| format!("chunk {c} past end"))?;
            let rs = u16_(b, p + 18 + zs)? as usize;
            let ec = u32_(b, p + 20 + zs)? as usize;
            let offs_at = p + 24 + zs;
            let offs: Vec<usize> = (0..ec).map(|i| u16_(b, offs_at + 2 * i).map(usize::from)).collect::<Result<_>>()?;
            let next = offs_at + 2 * ec;
            heads.push((start, end, z, rs, offs, &b[p..next]));
            p = next;
        }
        let metas: Vec<Result<Vec<(usize, usize, usize, u64)>>> = heads
            .par_iter()
            .enumerate()
            .map(|(c, (_, _, z, rs, offs, _))| {
                let raw = inflate(z, *rs).with_context(|| format!("chunk {c}"))?;
                ensure!(offs.first().is_none_or(|&o| o == 0), "chunk {c} does not start with a record");
                let mut out = Vec::with_capacity(offs.len());
                for (i, &o) in offs.iter().enumerate() {
                    let size = u16_(&raw, o + 4)? as usize;
                    let next = offs.get(i + 1).copied().unwrap_or(raw.len());
                    ensure!(o + size <= next, "chunk {c}: overlapping records");
                    // Auto-key records store their key (position) at the key offset too.
                    let key = record_key(def, &raw[o..o + size])?;
                    out.push((o, size, next - o - size, key));
                }
                Ok(out)
            })
            .collect();
        let (mut chunks, mut recs) = (Vec::with_capacity(cc), Vec::new());
        for (c, ((start, end, z, rs, _, bytes), meta)) in heads.into_iter().zip(metas).enumerate() {
            let meta = meta?;
            chunks.push(OrigChunk { start, end, z, raw_size: rs, bytes, first: recs.len(), count: meta.len() });
            for (off, size, tail, key) in meta {
                recs.push(CachedRec { chunk: c, off, size, tail, key });
            }
        }
        (Layout::Cached { id_offset, chunks, recs }, p)
    };
    let section_start = p;
    let rest = &b[p..];
    if rest.is_empty() || rest.iter().all(|&x| x == 0) {
        return Ok((layout, None, section_start));
    }
    let rec_count = u32_(rest, 4)? as usize;
    let rs = u32_(rest, 8)? as usize;
    let es = u32_(rest, 12)? as usize;
    p = 20;
    let recs = split_records(rest.get(p..p + rs).context("variant records past end")?, rec_count)?;
    let extra = rest.get(p + rs..p + rs + es).context("variant extra past end")?;
    Ok((layout, Some(Variants { recs, extra }), section_start))
}

/// Inflated chunks of a cached table, kept only for the chunks that are needed.
struct RawChunks<'c, 'a> {
    chunks: &'c [OrigChunk<'a>],
    raw: HashMap<usize, Vec<u8>>,
}

impl RawChunks<'_, '_> {
    fn get(&mut self, c: usize) -> Result<&[u8]> {
        if !self.raw.contains_key(&c) {
            let ch = &self.chunks[c];
            let raw = inflate(ch.z, ch.raw_size).with_context(|| format!("chunk {c}"))?;
            self.raw.insert(c, raw);
        }
        Ok(&self.raw[&c])
    }

    fn record(&mut self, r: &CachedRec) -> Result<(Vec<u8>, Vec<u8>)> {
        let raw = self.get(r.chunk)?;
        Ok((raw[r.off..r.off + r.size].to_vec(), raw[r.off + r.size..r.off + r.size + r.tail].to_vec()))
    }
}

// ---------------------------------------------------------------------------------------------
// Table rebuild

/// Alias map change for one record: (alias lowercase, key).
type AliasPair = (String, u64);

struct TableResult {
    body: Vec<u8>,
    alias_removed: Vec<AliasPair>,
    alias_added: Vec<AliasPair>,
    changed_records: usize,
    new_records: usize,
    removed_records: usize,
}

fn alias_of(x: &XRec) -> Option<String> {
    x.get("alias").filter(|a| !a.is_empty()).map(|a| a.to_ascii_lowercase())
}

/// Key of an XML record as it would be stored (multi-key tables), computed by encoding its key
/// attributes into a scratch record.
fn xml_key(enc: &EncCtx, def: &TableDef, ix: &Indexes, x: &XRec) -> Result<(u64, Option<u8>)> {
    let (el_idx, sub, user) = resolve_el(def, x)?;
    let el = &def.els[el_idx];
    let idx = ix.get(el_idx, sub);
    let size = sub.map_or(el.size, |s| el.subs[s].size) as usize;
    let mut buf = vec![0u8; size.max(el.keyoffset as usize + 8)];
    buf[0] = el_idx as u8;
    let mut sink = Sink::new(0);
    let user: HashMap<&str, &str> = user.iter().map(|(k, v)| (*k, &**v)).collect();
    for (name, (i, j)) in &idx.id_slots {
        let (i, j) = (*i, *j);
        let a = idx.attrs[i];
        let r = idx.slot(i, j);
        match user.get(name.as_str()) {
            Some(v) => encode_value(enc, a, v, &mut buf[r], &mut sink),
            None => encode_default(enc, a, &mut buf[r], &mut sink),
        }
        .with_context(|| format!("{}.{name}", def.name))?;
    }
    let key = record_key(def, &buf)?;
    let tag = if x.variant { Some(record_tag(def, &buf)?) } else { None };
    Ok((key, tag))
}

/// Decodes one built record and checks it says what its XML said.
fn verify_record(enc: &EncCtx, dctx: &Ctx, def: &TableDef, ix: &Indexes, rec: &[u8], strings: &[u8], x: &XRec) -> Result<()> {
    let mut line = String::new();
    decode::format_record(dctx, def, &Record { el: rec, strings }, &mut line);
    let text = format!("<table type=\"{}\">{line}</table>", def.name);
    let (_, _, back) = parse_table_xml(&text)?;
    let back = back.into_iter().next().context("record did not decode")?;
    let (el_idx, sub, _) = resolve_el(def, x)?;
    let idx = ix.get(el_idx, sub);
    for (name, &(i, _)) in &idx.names {
        let a = idx.attrs[i];
        let want = x.get(name).map(str::to_string).unwrap_or_else(|| default_text(a));
        let got = back.get(name).map(str::to_string).unwrap_or_else(|| default_text(a));
        ensure!(
            same_attr(enc, a, &want, &got),
            "{}: {name} was written as {got:?} but the XML says {want:?}",
            def.name
        );
    }
    Ok(())
}

/// Writes an auto-key record's key (its position) at the element's key offset.
fn stamp_key(def: &TableDef, rec: &mut [u8], key: u64) -> Result<()> {
    let el = def.els.get(rec[0] as usize).context("bad element type")?;
    let o = el.keyoffset as usize;
    rec.get_mut(o..o + 8).context("key outside record")?.copy_from_slice(&key.to_le_bytes());
    Ok(())
}

/// One record of a rebuilt cached table: unchanged (by original index) or built.
enum Block {
    Orig(usize),
    New(Vec<u8>, Vec<u8>),
}

/// What the write pass needs from the original table, plus the aliases this edit adds. Built
/// before any table is written so references to new aliases resolve.
struct Plan<'a> {
    layout: Layout<'a>,
    variants: Option<Variants<'a>>,
    section_start: usize,
    /// Original main records in decoder order: key (multi-key) or stored position (auto-key).
    orig_keys: Vec<u64>,
    /// Multi-key tables: the key of each main record in the edited XML.
    new_keys: Vec<u64>,
    added: Vec<AliasPair>,
}

fn plan_table<'a>(enc: &EncCtx, def: &TableDef, blob: &TableBlob<'a>, orig_x: &[XRec], new_x: &[XRec]) -> Result<Plan<'a>> {
    let autokey = blob.kind == 1;
    let (layout, variants, section_start) = parse_layout(def, blob)?;
    let (orig_keys, next): (Vec<u64>, u64) = match &layout {
        Layout::Plain { slots, .. } => (
            slots.iter().filter(|(_, e)| !e).map(|(r, _)| record_key(def, r)).collect::<Result<_>>()?,
            slots.len() as u64 + 1,
        ),
        Layout::Cached { recs, .. } => {
            (recs.iter().map(|r| r.key).collect(), recs.iter().map(|r| r.key).max().unwrap_or(0) + 1)
        }
    };
    let ox: Vec<&XRec> = orig_x.iter().filter(|x| !x.variant).collect();
    let nx: Vec<&XRec> = new_x.iter().filter(|x| !x.variant).collect();
    let new_keys: Vec<u64> = if autokey {
        Vec::new()
    } else {
        ensure!(ox.len() == orig_keys.len(), "internal: decoded record count mismatch in {}", def.name);
        // A record whose tag text equals an original record's has that record's key; only
        // edited and new records need their key computed. Try the same position first.
        let by_src = std::sync::OnceLock::new();
        let unchanged = |i: usize, x: &XRec| -> Option<usize> {
            let src = x.src?;
            if ox.get(i).and_then(|o| o.src) == Some(src) {
                return Some(i);
            }
            let m: &FxHashMap<&str, usize> =
                by_src.get_or_init(|| ox.iter().enumerate().filter_map(|(j, o)| o.src.map(|s| (s, j))).collect());
            m.get(src).copied()
        };
        let keys: Vec<u64> = nx
            .par_iter()
            .enumerate()
            .map_init(
                || Indexes::new(def),
                |ix, (i, x)| match unchanged(i, x) {
                    Some(j) => Ok(orig_keys[j]),
                    None => xml_key(enc, def, ix, x).map(|k| k.0),
                },
            )
            .collect::<Result<_>>()?;
        let mut seen = HashSet::with_capacity(keys.len());
        for &k in &keys {
            ensure!(seen.insert(k), "{}: two records have the same key {k:#x}", def.name);
        }
        keys
    };
    let same_aliases = ox.len() == nx.len() && ox.iter().zip(&nx).all(|(a, b)| a.get("alias") == b.get("alias"));
    let added = if autokey && same_aliases {
        Vec::new() // same aliases at the same positions
    } else {
        let orig: HashSet<AliasPair> = ox.iter().zip(&orig_keys).filter_map(|(x, &k)| alias_of(x).map(|a| (a, k))).collect();
        let mut added = Vec::new();
        for (i, x) in nx.iter().enumerate() {
            let Some(a) = alias_of(x) else { continue };
            let k = if autokey {
                orig_keys.get(i).copied().unwrap_or(next + (i - orig_keys.len()) as u64)
            } else {
                new_keys[i]
            };
            let pair = (a, k);
            if !orig.contains(&pair) {
                added.push(pair);
            }
        }
        added
    };
    Ok(Plan { layout, variants, section_start, orig_keys, new_keys, added })
}

#[allow(clippy::too_many_arguments)]
fn rebuild_table(
    enc: &EncCtx,
    dctx: &Ctx,
    def: &TableDef,
    blob: &TableBlob,
    plan: Plan,
    orig_x: &[XRec],
    new_x: &[XRec],
    force: bool,
) -> Result<TableResult> {
    let Plan { layout, variants, section_start, orig_keys, new_keys, .. } = plan;
    let autokey = blob.kind == 1;
    let ix = &Indexes::new(def);
    let orig_var: Vec<&[u8]> = variants.as_ref().map(|v| v.recs.clone()).unwrap_or_default();
    let (ox_main, ox_var): (Vec<&XRec>, Vec<&XRec>) = orig_x.iter().partition(|x| !x.variant);
    ensure!(
        ox_main.len() == orig_keys.len() && ox_var.len() == orig_var.len(),
        "internal: decoded record count mismatch in {}",
        def.name
    );
    let (nx_main, nx_var): (Vec<&XRec>, Vec<&XRec>) = new_x.iter().partition(|x| !x.variant);

    // Match main records.
    let mut matched: Vec<Option<usize>> = Vec::with_capacity(nx_main.len());
    if autokey {
        ensure!(
            nx_main.len() >= orig_keys.len(),
            "{}: records were removed, but this is an auto-key table (keys are positions, so other \
             tables' references would shift). Edit or append records instead",
            def.name
        );
        for i in 0..nx_main.len() {
            matched.push((i < orig_keys.len()).then_some(i));
        }
    } else {
        let by_key: HashMap<u64, usize> = orig_keys.iter().enumerate().map(|(i, &k)| (k, i)).collect();
        matched.extend(new_keys.iter().map(|k| by_key.get(k).copied()));
    }
    let kept: HashSet<usize> = matched.iter().flatten().copied().collect();
    let removed = orig_keys.len() - kept.len();
    let mut changed = 0usize;
    let mut added = 0usize;

    // Aliases (main records only).
    let orig_alias: HashSet<AliasPair> =
        ox_main.iter().zip(&orig_keys).filter_map(|(x, &k)| alias_of(x).map(|a| (a, k))).collect();

    let mut new_alias: HashSet<AliasPair> = HashSet::new();
    let body = match &layout {
        Layout::Plain { lowmem, slots, extra } => {
            let (lowmem, extra) = (*lowmem, *extra);
            let orig_main: Vec<&[u8]> = slots.iter().filter(|(_, e)| !e).map(|(r, _)| *r).collect();
            let mut sink = Sink::new(extra.len());
            let mut out_recs: Vec<Cow<[u8]>> = Vec::new();
            let mut built: Vec<(usize, Vec<u8>)> = Vec::new(); // (xml index, record) for verification
            // `stamp`: key to write into a new auto-key record (its position).
            let mut make = |i: usize, x: &XRec, o: Option<usize>, sink: &mut Sink, stamp: Option<u64>| -> Result<Cow<[u8]>> {
                Ok(match o {
                    Some(o) if same_record(ox_main[o], x) => Cow::Borrowed(orig_main[o]),
                    Some(o) => {
                        changed += 1;
                        let rec = build_record(enc, def, ix, x, Some((orig_main[o], ox_main[o])), sink)?;
                        built.push((i, rec.clone()));
                        Cow::Owned(rec)
                    }
                    None => {
                        added += 1;
                        let mut rec = build_record(enc, def, ix, x, None, sink)?;
                        if let Some(k) = stamp {
                            stamp_key(def, &mut rec, k)?;
                        }
                        built.push((i, rec.clone()));
                        Cow::Owned(rec)
                    }
                })
            };
            if autokey {
                // Keep empty slots where they were; the n-th non-empty slot holds the n-th record.
                let mut it = nx_main.iter().enumerate();
                for (pos, (r, empty)) in slots.iter().enumerate() {
                    if *empty {
                        out_recs.push(Cow::Borrowed(*r));
                        continue;
                    }
                    let (i, x) = it.next().expect("count checked above");
                    if let Some(a) = alias_of(x) {
                        new_alias.insert((a, pos as u64 + 1));
                    }
                    out_recs.push(make(i, x, matched[i], &mut sink, None)?);
                }
                for (i, x) in it {
                    let pos = out_recs.len() as u64 + 1;
                    if let Some(a) = alias_of(x) {
                        new_alias.insert((a, pos));
                    }
                    out_recs.push(make(i, x, None, &mut sink, Some(pos))?);
                }
            } else {
                for (i, x) in nx_main.iter().enumerate() {
                    if let Some(a) = alias_of(x) {
                        new_alias.insert((a, new_keys[i]));
                    }
                    out_recs.push(make(i, x, matched[i], &mut sink, None)?);
                }
            }
            let mut new_extra = extra.to_vec();
            new_extra.extend_from_slice(&sink.buf);
            for (i, rec) in &built {
                verify_record(enc, dctx, def, ix, rec, &new_extra, nx_main[*i])?;
            }
            let records_len: usize = out_recs.iter().map(|r| r.len()).sum();
            let mut body = Vec::with_capacity(18 + records_len + new_extra.len());
            body.push(0u8);
            if autokey {
                body.extend_from_slice(&(out_recs.len() as u64 + 1).to_le_bytes());
            } else {
                body.extend_from_slice(&u32::try_from(out_recs.len())?.to_le_bytes());
            }
            body.extend_from_slice(&u32::try_from(records_len).context("table too large")?.to_le_bytes());
            body.extend_from_slice(&u32::try_from(new_extra.len()).context("strings too large")?.to_le_bytes());
            body.push(lowmem);
            for r in &out_recs {
                body.extend_from_slice(r);
            }
            body.extend_from_slice(&new_extra);
            body
        }
        Layout::Cached { id_offset, chunks, recs } => {
            let mut raws = RawChunks { chunks, raw: HashMap::new() };
            let mut blocks: Vec<(u64, Block)> = Vec::with_capacity(nx_main.len());
            let mut next_key = orig_keys.iter().max().copied().unwrap_or(0) + 1;
            for (i, x) in nx_main.iter().enumerate() {
                let key = match (autokey, matched[i]) {
                    (false, _) => new_keys[i],
                    (true, Some(o)) => orig_keys[o],
                    (true, None) => {
                        next_key += 1;
                        next_key - 1
                    }
                };
                if let Some(a) = alias_of(x) {
                    new_alias.insert((a, key));
                }
                let block = match matched[i] {
                    Some(o) if same_record(ox_main[o], x) => Block::Orig(o),
                    m => {
                        let (rec0, mut tail) = match m {
                            Some(o) => {
                                changed += 1;
                                let (r, t) = raws.record(&recs[o])?;
                                (Some(r), t)
                            }
                            None => {
                                added += 1;
                                (None, Vec::new())
                            }
                        };
                        let mut sink = Sink::new(tail.len());
                        let base = rec0.as_deref().zip(m.map(|o| ox_main[o]));
                        let mut rec = build_record(enc, def, ix, x, base, &mut sink)?;
                        if autokey && m.is_none() {
                            stamp_key(def, &mut rec, key)?;
                        }
                        tail.extend_from_slice(&sink.buf);
                        verify_record(enc, dctx, def, ix, &rec, &tail, x)?;
                        Block::New(rec, tail)
                    }
                };
                blocks.push((key, block));
            }
            if !autokey {
                blocks.sort_by_key(|b| b.0);
            }
            let len = |b: &Block| match b {
                Block::Orig(o) => recs[*o].size + recs[*o].tail,
                Block::New(r, t) => r.len() + t.len(),
            };
            // Chunk with the client's rule.
            let limit = chunk_limit(chunks);
            let mut groups: Vec<(u64, u64, usize, Vec<usize>)> = Vec::new(); // start, end, raw len, block idx
            for (bi, (key, b)) in blocks.iter().enumerate() {
                let l = len(b);
                if groups.last().is_none_or(|g| g.2 + l >= limit) {
                    groups.push((*key, *key, 0, Vec::new()));
                }
                let g = groups.last_mut().unwrap();
                g.1 = *key;
                g.2 += l;
                g.3.push(bi);
            }
            // A group made of exactly one original chunk's records, in order, is that chunk.
            let reuse: Vec<Option<usize>> = groups
                .iter()
                .map(|(start, end, _, idxs)| {
                    let first = match blocks[idxs[0]].1 {
                        Block::Orig(o) => o,
                        Block::New(..) => return None,
                    };
                    let c = recs[first].chunk;
                    let ch = &chunks[c];
                    let same = ch.first == first
                        && ch.count == idxs.len()
                        && ch.start == *start
                        && ch.end == *end
                        && idxs.iter().enumerate().all(|(k, &bi)| matches!(blocks[bi].1, Block::Orig(o) if o == first + k));
                    same.then_some(c)
                })
                .collect();
            // Inflate the original chunks that rebuilt groups take records from.
            for (g, r) in groups.iter().zip(&reuse) {
                if r.is_none() {
                    for &bi in &g.3 {
                        if let Block::Orig(o) = blocks[bi].1 {
                            raws.get(recs[o].chunk)?;
                        }
                    }
                }
            }
            let raws = &raws;
            let encoded: Vec<Result<Cow<[u8]>>> = groups
                .par_iter()
                .zip(reuse.par_iter())
                .map(|((start, end, raw_len, idxs), reuse)| {
                    if let Some(c) = reuse {
                        return Ok(Cow::Borrowed(chunks[*c].bytes));
                    }
                    ensure!(*raw_len <= u16::MAX as usize, "{}: a chunk exceeds 65535 bytes", def.name);
                    let mut raw = Vec::with_capacity(*raw_len);
                    let mut offs = Vec::with_capacity(idxs.len());
                    for &bi in idxs {
                        offs.push(raw.len() as u16);
                        match &blocks[bi].1 {
                            Block::Orig(o) => {
                                let r = &recs[*o];
                                let src = &raws.raw[&r.chunk];
                                raw.extend_from_slice(&src[r.off..r.off + r.size + r.tail]);
                            }
                            Block::New(rec, tail) => {
                                raw.extend_from_slice(rec);
                                raw.extend_from_slice(tail);
                            }
                        }
                    }
                    let z = deflate(&raw)?;
                    ensure!(z.len() <= u16::MAX as usize, "{}: a compressed chunk exceeds 65535 bytes", def.name);
                    let mut b = Vec::with_capacity(24 + z.len() + 2 * offs.len());
                    b.extend_from_slice(&start.to_le_bytes());
                    b.extend_from_slice(&end.to_le_bytes());
                    b.extend_from_slice(&(z.len() as u16).to_le_bytes());
                    b.extend_from_slice(&z);
                    b.extend_from_slice(&(raw.len() as u16).to_le_bytes());
                    b.extend_from_slice(&(offs.len() as u32).to_le_bytes());
                    for o in offs {
                        b.extend_from_slice(&o.to_le_bytes());
                    }
                    Ok(Cow::Owned(b))
                })
                .collect();
            let mut body = vec![1u8];
            body.extend_from_slice(&u32::try_from(groups.len())?.to_le_bytes());
            body.extend_from_slice(&id_offset.to_le_bytes());
            for c in encoded {
                body.extend_from_slice(&c?);
            }
            body
        }
    };

    // Variant section.
    let mut body = body;
    let mut var_removed = 0usize;
    let var_section = build_variants(enc, dctx, def, ix, variants.as_ref(), &orig_var, &ox_var, &nx_var, &mut changed, &mut added, &mut var_removed, force, autokey)?;
    match var_section {
        Some(sec) => body.extend_from_slice(&sec),
        None => body.extend_from_slice(&blob.body[section_start..]),
    }

    Ok(TableResult {
        body,
        alias_removed: orig_alias.difference(&new_alias).cloned().collect(),
        alias_added: new_alias.difference(&orig_alias).cloned().collect(),
        changed_records: changed,
        new_records: added,
        removed_records: removed + var_removed,
    })
}

/// Same element and exactly the same attribute values (order-insensitive). Anything else goes
/// through the per-attribute comparison in `build_record`.
fn same_record(a: &XRec, b: &XRec) -> bool {
    if a.src.is_some() && a.src == b.src {
        return true;
    }
    if a.el != b.el || a.attrs.len() != b.attrs.len() {
        return false;
    }
    if a.attrs == b.attrs {
        return true;
    }
    let m: HashMap<&str, &str> = a.attrs.iter().map(|(k, v)| (*k, &**v)).collect();
    b.attrs.iter().all(|(k, v)| m.get(k) == Some(&&**v))
}

/// Rebuilds the variant section when its records changed; `None` keeps the original bytes.
#[allow(clippy::too_many_arguments)]
fn build_variants(
    enc: &EncCtx,
    dctx: &Ctx,
    def: &TableDef,
    ix: &Indexes,
    orig: Option<&Variants>,
    orig_recs: &[&[u8]],
    ox: &[&XRec],
    nx: &[&XRec],
    changed: &mut usize,
    added: &mut usize,
    removed: &mut usize,
    force: bool,
    autokey: bool,
) -> Result<Option<Vec<u8>>> {
    let unchanged = ox.len() == nx.len() && ox.iter().zip(nx).all(|(a, b)| same_record(a, b));
    if unchanged && !(force && orig.is_some()) {
        return Ok(None);
    }
    let extra = orig.map(|v| v.extra).unwrap_or(&[]);
    let by_key: HashMap<(u64, u8), usize> = orig_recs
        .iter()
        .enumerate()
        .map(|(i, r)| Ok(((record_key(def, r)?, record_tag(def, r)?), i)))
        .collect::<Result<_>>()?;
    // Auto-key tables: a variant's key is the position of the record it overrides, which the
    // XML does not carry, so variants are matched by order and cannot be added or removed.
    if autokey {
        ensure!(
            nx.len() == ox.len(),
            "{}: variant records were added or removed, but this is an auto-key table (their keys \
             are record positions the XML does not show). Edit them instead",
            def.name
        );
    }
    let mut sink = Sink::new(extra.len());
    let mut recs: Vec<Vec<u8>> = Vec::with_capacity(nx.len());
    let mut built = Vec::new();
    let mut kept = HashSet::new();
    for (i, x) in nx.iter().enumerate() {
        let found = if autokey {
            Some(i)
        } else {
            let (k, t) = xml_key(enc, def, ix, x)?;
            by_key.get(&(k, t.unwrap_or(0))).copied()
        };
        if let Some(o) = found {
            ensure!(kept.insert(o), "{}: two variant records have the same key and publisher", def.name);
        }
        let rec = match found.as_ref() {
            Some(&o) if same_record(ox[o], x) => orig_recs[o].to_vec(),
            Some(&o) => {
                *changed += 1;
                let r = build_record(enc, def, ix, x, Some((orig_recs[o], ox[o])), &mut sink)?;
                built.push(i);
                r
            }
            None => {
                *added += 1;
                let r = build_record(enc, def, ix, x, None, &mut sink)?;
                built.push(i);
                r
            }
        };
        recs.push(rec);
    }
    *removed += ox.len() - kept.len();
    let mut new_extra = extra.to_vec();
    new_extra.extend_from_slice(&sink.buf);
    for &i in &built {
        verify_record(enc, dctx, def, ix, &recs[i], &new_extra, nx[i])?;
    }
    Ok(Some(variant_section(def, &recs, &new_extra)?))
}

/// Serializes a variant section: header, records, strings, tags (first-appearance order), and
/// the key index (keys ascending; per key, entries sorted by tag value).
fn variant_section(def: &TableDef, recs: &[Vec<u8>], extra: &[u8]) -> Result<Vec<u8>> {
    let mut tags: Vec<u8> = Vec::new();
    let mut index: BTreeMap<u64, Vec<(u8, u32)>> = BTreeMap::new();
    for (i, r) in recs.iter().enumerate() {
        let t = record_tag(def, r)?;
        if !tags.contains(&t) {
            tags.push(t);
        }
        index.entry(record_key(def, r)?).or_default().push((t, i as u32));
    }
    let records: Vec<u8> = recs.concat();
    let mut b = Vec::new();
    b.extend_from_slice(&(index.len() as u32).to_le_bytes());
    b.extend_from_slice(&(recs.len() as u32).to_le_bytes());
    b.extend_from_slice(&u32::try_from(records.len())?.to_le_bytes());
    b.extend_from_slice(&u32::try_from(extra.len())?.to_le_bytes());
    b.extend_from_slice(&(tags.len() as u32).to_le_bytes());
    b.extend_from_slice(&records);
    b.extend_from_slice(extra);
    b.extend_from_slice(&tags);
    for (key, mut ents) in index {
        ents.sort_by_key(|(t, _)| *t);
        ensure!(ents.len() <= 255, "{}: too many variants of one key", def.name);
        b.extend_from_slice(&key.to_le_bytes());
        b.push(ents.len() as u8);
        for (t, ri) in ents {
            let ti = tags.iter().position(|&x| x == t).unwrap() as u8;
            b.push(ti);
            b.extend_from_slice(&ri.to_le_bytes());
        }
    }
    Ok(b)
}

// ---------------------------------------------------------------------------------------------
// Alias trie

/// Splits an alias into lookup tokens; each keeps its trailing separator (`_`, `.`, `:`).
fn tokens(s: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    for (i, c) in s.iter().enumerate() {
        if matches!(c, b'_' | b'.' | b':') {
            out.push(&s[start..=i]);
            start = i + 1;
        }
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

enum Entry<'a> {
    Leaf(Cow<'a, [u8]>, u64),
    Branch(Cow<'a, [u8]>, Vec<Entry<'a>>),
}

impl Entry<'_> {
    fn name(&self) -> &[u8] {
        match self {
            Entry::Leaf(s, _) | Entry::Branch(s, _) => s,
        }
    }
}

/// Token trie over borrowed alias bytes; node 0 is the root.
struct Trie<'a> {
    key: Vec<Option<u64>>,
    children: Vec<Vec<(&'a [u8], u32)>>,
}

impl<'a> Trie<'a> {
    fn new() -> Self {
        Trie { key: vec![None], children: vec![Vec::new()] }
    }

    /// Adds an alias below node 0 (`toks` are its tokens after those node 0 stands for).
    fn insert(
        &mut self,
        find: &mut FxHashMap<(u32, &'a [u8]), u32>,
        toks: &[&'a [u8]],
        k: u64,
        alias: &[u8],
    ) -> Result<()> {
        ensure!(k < (1 << 63), "alias key {k:#x} too large");
        let mut n = 0u32;
        for &tok in toks {
            n = match find.entry((n, tok)) {
                std::collections::hash_map::Entry::Occupied(e) => *e.get(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    let id = self.key.len() as u32;
                    self.key.push(None);
                    self.children.push(Vec::new());
                    self.children[n as usize].push((tok, id));
                    *e.insert(id)
                }
            };
        }
        let slot = &mut self.key[n as usize];
        ensure!(slot.is_none_or(|x| x == k), "alias {:?} maps to two keys", String::from_utf8_lossy(alias));
        *slot = Some(k);
        Ok(())
    }

    /// Children of a node as trie entries, sorted by name.
    fn entries(&self, node: u32) -> Vec<Entry<'a>> {
        let kids = &self.children[node as usize];
        let mut out = Vec::with_capacity(kids.len());
        for &(tok, child) in kids {
            let sub = (!self.children[child as usize].is_empty()).then(|| self.entries(child));
            expand(tok, self.key[child as usize], sub, &mut out);
        }
        out.sort_unstable_by(|a, b| a.name().cmp(b.name()));
        out
    }
}

/// The entries one trie node becomes in its parent's list. A token that both ends an alias and
/// continues others becomes a leaf plus "lifted" siblings with the token prepended (the client's
/// lookup retries with the next token concatenated when it finds a leaf too early).
fn expand<'a>(tok: &'a [u8], key: Option<u64>, sub: Option<Vec<Entry<'a>>>, out: &mut Vec<Entry<'a>>) {
    match (key, sub) {
        (Some(k), None) => out.push(Entry::Leaf(Cow::Borrowed(tok), k)),
        (None, sub) => out.push(Entry::Branch(Cow::Borrowed(tok), sub.unwrap_or_default())),
        (Some(k), Some(sub)) => {
            out.push(Entry::Leaf(Cow::Borrowed(tok), k));
            for e in sub {
                out.push(match e {
                    Entry::Leaf(s, k) => Entry::Leaf(Cow::Owned([tok, &s].concat()), k),
                    Entry::Branch(s, c) => Entry::Branch(Cow::Owned([tok, &s].concat()), c),
                });
            }
        }
    }
}

/// Top-level trie entries.
fn top_entries(aliases: &[(Vec<u8>, u64)]) -> Result<Vec<Entry<'_>>> {
    let all: Vec<u32> = (0..aliases.len() as u32).collect();
    group_entries(aliases, &all, 0)
}

/// Entries for the aliases `idx`, which share their first `depth` tokens and all have more.
/// Groups by the next token and builds the groups in parallel; a group larger than
/// `SPLIT` is split again on the token after (`text:` alone holds ~45% of all aliases).
fn group_entries<'a>(aliases: &'a [(Vec<u8>, u64)], idx: &[u32], depth: usize) -> Result<Vec<Entry<'a>>> {
    const SPLIT: usize = 20_000;
    let mut groups: FxHashMap<&'a [u8], Vec<u32>> = FxHashMap::default();
    for &i in idx {
        let a = &aliases[i as usize].0;
        let tok = tokens(a).get(depth).copied().context("empty alias")?;
        groups.entry(tok).or_default().push(i);
    }
    let groups: Vec<(&[u8], Vec<u32>)> = groups.into_iter().collect();
    let parts: Vec<Result<Vec<Entry>>> = groups
        .par_iter()
        .map(|(tok, idx)| {
            let mut key = None;
            let mut deeper = Vec::with_capacity(idx.len());
            for &i in idx {
                let (a, k) = &aliases[i as usize];
                if tokens(a).len() == depth + 1 {
                    ensure!(*k < (1 << 63), "alias key {k:#x} too large");
                    ensure!(key.is_none_or(|x| x == *k), "alias {:?} maps to two keys", String::from_utf8_lossy(a));
                    key = Some(*k);
                } else {
                    deeper.push(i);
                }
            }
            let sub = if deeper.is_empty() {
                None
            } else if deeper.len() > SPLIT {
                Some(group_entries(aliases, &deeper, depth + 1)?)
            } else {
                let mut t = Trie::new();
                let mut find = FxHashMap::default();
                find.reserve(deeper.len() * 2);
                for &i in &deeper {
                    let (a, k) = &aliases[i as usize];
                    t.insert(&mut find, &tokens(a)[depth + 1..], *k, a)?;
                }
                drop(find);
                Some(t.entries(0))
            };
            let mut out = Vec::new();
            expand(tok, key, sub, &mut out);
            Ok(out)
        })
        .collect();
    let mut out = Vec::new();
    for p in parts {
        out.extend(p?);
    }
    out.sort_unstable_by(|a, b| a.name().cmp(b.name()));
    Ok(out)
}

/// Every alias in a serialized alias block as raw (ANSI) bytes, with its key.
pub fn parse_alias_bytes(block: &[u8]) -> Result<Vec<(Vec<u8>, u64)>> {
    let root = u64_(block, 0)?;
    let count = u32_(block, 8)? as usize;
    let pool_at = 12 + 16 * count;
    let pool_len = u32_(block, pool_at)? as usize;
    let pool = block.get(pool_at + 4..pool_at + 4 + pool_len).context("alias pool past end")?;
    let range = |d: u64| ((((d as u32) >> 1) & 0x7FFF_FFFF) as usize, (d >> 32) as usize);
    let mut out = Vec::new();
    let mut stack = vec![(range(root), Vec::new())];
    while let Some(((start, end), prefix)) = stack.pop() {
        for i in start..=end {
            ensure!(i < count, "alias node {i} out of range");
            let off = u64_(block, 12 + 16 * i)? as usize;
            let data = u64_(block, 20 + 16 * i)?;
            let s = pool.get(off..).context("alias string out of range")?;
            let s = &s[..s.iter().position(|&c| c == 0).context("unterminated alias")?];
            let name = [prefix.as_slice(), s].concat();
            if data & 1 != 0 {
                out.push((name, data >> 1));
            } else {
                stack.push((range(data), name));
            }
        }
    }
    Ok(out)
}

/// Serializes the alias map (`DrAliasMapImpl` multi-dictionary array). Returns (block, nodes).
pub fn build_alias_block(aliases: &[(Vec<u8>, u64)]) -> Result<(Vec<u8>, u64)> {
    let top = top_entries(aliases)?;
    // Breadth-first: each node's children are a contiguous, sorted range.
    let mut nodes: Vec<(&[u8], u64)> = Vec::with_capacity(aliases.len() * 2);
    let mut queue: std::collections::VecDeque<(usize, &[Entry])> = Default::default();
    let range = |start: usize, len: usize| -> Result<u64> {
        ensure!(len > 0 && start + len - 1 < (1 << 31), "alias trie too large");
        Ok(((start as u64) << 1) | (((start + len - 1) as u64) << 32))
    };
    let root_range = range(0, top.len())?;
    fn push_group<'e>(group: &'e [Entry], nodes: &mut Vec<(&'e [u8], u64)>) -> usize {
        let first = nodes.len();
        for e in group {
            nodes.push((e.name(), 0));
        }
        first
    }
    let first = push_group(&top, &mut nodes);
    queue.push_back((first, &top));
    while let Some((first, group)) = queue.pop_front() {
        for (i, e) in group.iter().enumerate() {
            nodes[first + i].1 = match e {
                Entry::Leaf(_, k) => (k << 1) | 1,
                Entry::Branch(_, children) => {
                    let start = push_group(children, &mut nodes);
                    queue.push_back((start, children));
                    range(start, children.len())?
                }
            };
        }
    }
    let mut pool = Vec::new();
    let mut b = Vec::with_capacity(16 + nodes.len() * 16);
    b.extend_from_slice(&root_range.to_le_bytes());
    b.extend_from_slice(&u32::try_from(nodes.len())?.to_le_bytes());
    for (s, data) in &nodes {
        b.extend_from_slice(&(pool.len() as u64).to_le_bytes());
        b.extend_from_slice(&data.to_le_bytes());
        pool.extend_from_slice(s);
        pool.push(0);
    }
    b.extend_from_slice(&u32::try_from(pool.len()).context("alias strings too large")?.to_le_bytes());
    b.extend_from_slice(&pool);
    Ok((b, nodes.len() as u64))
}

/// The client's `DrAliasMapImpl::findFromMultiDicArray`, over a serialized alias block.
pub fn alias_lookup(block: &[u8], alias: &[u8]) -> Option<u64> {
    let root = u64_(block, 0).ok()?;
    let count = u32_(block, 8).ok()? as usize;
    let pool_at = 12 + 16 * count;
    let pool_len = u32_(block, pool_at).ok()? as usize;
    let pool = block.get(pool_at + 4..pool_at + 4 + pool_len)?;
    let node = |i: usize| -> Option<(&[u8], u64)> {
        let off = u64_(block, 12 + 16 * i).ok()? as usize;
        let data = u64_(block, 20 + 16 * i).ok()?;
        let s = &pool[off..];
        Some((&s[..s.iter().position(|&c| c == 0)?], data))
    };
    let search = |s: &[u8], start: usize, end: usize| -> Option<usize> {
        let (mut lo, mut hi) = (start as i64, end as i64);
        while lo <= hi {
            let mid = ((lo + hi) / 2) as usize;
            match node(mid)?.0.cmp(s) {
                std::cmp::Ordering::Less => lo = mid as i64 + 1,
                std::cmp::Ordering::Greater => hi = mid as i64 - 1,
                std::cmp::Ordering::Equal => return Some(mid),
            }
        }
        None
    };
    let lower = alias.to_ascii_lowercase();
    let toks = tokens(&lower);
    let (mut start, mut end) = ((((root as u32) >> 1) & 0x7FFF_FFFF) as usize, (root >> 32) as usize);
    let mut v5 = 0usize;
    let mut dst: Vec<u8> = toks.first()?.to_vec();
    loop {
        let found = loop {
            if let Some(i) = search(&dst, start, end) {
                let (_, data) = node(i)?;
                if data & 1 == 0 || v5 + 1 >= toks.len() {
                    break i;
                }
            }
            v5 += 1;
            if v5 >= toks.len() {
                return None;
            }
            dst.extend_from_slice(toks[v5]);
        };
        let (_, data) = node(found)?;
        if data & 1 != 0 {
            return Some(data >> 1);
        }
        start = (((data as u32) >> 1) & 0x7FFF_FFFF) as usize;
        end = (data >> 32) as usize;
        v5 += 1;
        if v5 >= toks.len() {
            return None;
        }
        dst = toks[v5].to_vec();
    }
}

// ---------------------------------------------------------------------------------------------
// File rebuild

pub struct Report {
    pub tables_changed: Vec<String>,
    pub records_changed: usize,
    pub records_added: usize,
    pub records_removed: usize,
    pub aliases_changed: usize,
    pub missing_xml: Vec<String>,
}

pub struct RebuildInput<'a> {
    /// The original .bin.
    pub original: &'a [u8],
    /// Folder of table XML decoded from it.
    pub xml_dir: &'a Path,
    pub schema: &'a crate::schema::Schema,
    /// Game data aliases for local data (header alias fields are copied from that file too).
    pub game_data: Option<&'a DataFile<'a>>,
    /// Rebuild every table through the writers even when unchanged (self-test).
    pub force: bool,
}

/// Rebuilds the table file. Returns `(file bytes, report)`; the bytes equal the original when
/// nothing changed.
pub fn rebuild(input: &RebuildInput) -> Result<(Vec<u8>, Report)> {
    let t0 = std::time::Instant::now();
    let df = DataFile::parse(input.original)?;
    let by_type = input.schema.by_type();
    let aliases: &[(String, u64)] = match (&df.aliases, input.game_data) {
        (Some(a), _) => a,
        (None, Some(g)) => g.aliases.as_deref().unwrap_or(&[]),
        (None, None) => &[],
    };
    let dctx = Ctx {
        tables_by_type: by_type.clone(),
        aliases: datafile::alias_index(aliases, &input.schema.tables.iter().map(|t| (t.name.as_str(), t.ty)).collect()),
        all_fields: false,
        icon_table: input.schema.tables.iter().find(|t| t.name == "icontexture").map(|t| t.ty),
    };
    let mut enc = EncCtx {
        by_type: by_type.clone(),
        by_name: input.schema.tables.iter().map(|t| (t.name.as_str(), t)).collect(),
        alias_fwd: aliases.iter().map(|(a, k)| (a.as_str(), *k)).collect(),
        added_fwd: HashMap::new(),
        icon_table: dctx.icon_table,
    };

    phase!(t0, "setup (parse, alias indexes)");
    let t0 = std::time::Instant::now();
    // Pass 1: find the changed tables (decode each and compare with its XML).
    type Changed = (String, String, PathBuf); // decoded original, edited XML, path
    let stage: Vec<Result<(Option<Changed>, Option<String>)>> = df
        .tables
        .par_iter()
        .map(|t| -> Result<(Option<Changed>, Option<String>)> {
            let Some(def) = by_type.get(&t.ty) else { return Ok((None, None)) };
            if def.major != t.major || def.minor != t.minor {
                return Ok((None, None)); // dumped raw by the decoder; nothing to rebuild from
            }
            let path = input.xml_dir.join(format!("{}.xml", def.name));
            let Ok(user) = std::fs::read(&path) else { return Ok((None, Some(def.name.clone()))) };
            let tt = std::time::Instant::now();
            let mut orig = Vec::with_capacity(user.len());
            decode::write_table(&dctx, def, t, &mut orig)?;
            if orig == user && !input.force {
                return Ok((None, None));
            }
            phase!(tt, "  {}: decode original", def.name);
            let orig = String::from_utf8(orig)?;
            let user = String::from_utf8(user).with_context(|| format!("{} is not UTF-8", path.display()))?;
            Ok((Some((orig, user, path)), None))
        })
        .collect();
    let stage: Vec<(Option<Changed>, Option<String>)> = stage.into_iter().collect::<Result<_>>()?;
    phase!(t0, "pass 1 (find changes)");
    let t0 = std::time::Instant::now();

    // Pass 2: parse the changed tables' XML and plan their alias changes.
    struct Prepared<'a> {
        orig_x: Vec<XRec<'a>>,
        new_x: Vec<XRec<'a>>,
        plan: Plan<'a>,
    }
    let prepared: Vec<Result<Option<Prepared>>> = df
        .tables
        .par_iter()
        .zip(stage.par_iter())
        .map(|(t, (c, _))| -> Result<Option<Prepared>> {
            let Some((orig, user, path)) = c else { return Ok(None) };
            let def = by_type[&t.ty];
            let tt = std::time::Instant::now();
            let (o, u) = rayon::join(|| parse_table_xml(orig), || parse_table_xml(user));
            let (_, _, orig_x) = o?;
            let (name, version, new_x) = u.with_context(|| format!("parsing {}", path.display()))?;
            ensure!(name == def.name, "{}: table type is {name:?}, expected {:?}", path.display(), def.name);
            let want = format!("{}.{}", t.major, t.minor);
            ensure!(version.is_empty() || version == want, "{}: version {version} but the .bin has {want}", path.display());
            phase!(tt, "  {}: parse both XMLs", def.name);
            let tt = std::time::Instant::now();
            let plan = plan_table(&enc, def, t, &orig_x, &new_x).with_context(|| format!("planning {}", def.name))?;
            phase!(tt, "  {}: plan", def.name);
            Ok(Some(Prepared { orig_x, new_x, plan }))
        })
        .collect();
    let mut prepared: Vec<Option<Prepared>> = prepared.into_iter().collect::<Result<_>>()?;
    for (t, p) in df.tables.iter().zip(&prepared) {
        if let Some(p) = p {
            let tn = &by_type[&t.ty].name;
            for (a, k) in &p.plan.added {
                enc.added_fwd.insert(format!("{tn}:{a}"), *k);
            }
        }
    }
    phase!(t0, "pass 2 (parse + plan)");
    let t0 = std::time::Instant::now();

    // Pass 3: write the changed tables.
    let enc = &enc;
    let results: Vec<Result<(Option<TableResult>, Option<String>)>> = df
        .tables
        .par_iter()
        .zip(prepared.par_iter_mut())
        .zip(stage.par_iter())
        .map(|((t, p), (_, missing))| -> Result<(Option<TableResult>, Option<String>)> {
            let Some(p) = p.take() else { return Ok((None, missing.clone())) };
            let def = by_type[&t.ty];
            let tt = std::time::Instant::now();
            let r = rebuild_table(enc, &dctx, def, t, p.plan, &p.orig_x, &p.new_x, input.force)
                .with_context(|| format!("rebuilding {}", def.name))?;
            phase!(tt, "  {}: rebuild table", def.name);
            Ok((Some(r), None))
        })
        .collect();
    phase!(t0, "pass 3 (write)");
    let t0 = std::time::Instant::now();

    let mut report = Report {
        tables_changed: Vec::new(),
        records_changed: 0,
        records_added: 0,
        records_removed: 0,
        aliases_changed: 0,
        missing_xml: Vec::new(),
    };
    let mut bodies: Vec<Cow<[u8]>> = Vec::with_capacity(df.tables.len());
    let (mut removed_aliases, mut added_aliases) = (Vec::new(), Vec::new());
    for (t, r) in df.tables.iter().zip(results) {
        let (res, missing) = r?;
        if let Some(m) = missing {
            report.missing_xml.push(m);
        }
        match res {
            Some(res) => {
                let name = by_type[&t.ty].name.clone();
                let modified = res.body != t.body;
                if modified || res.changed_records + res.new_records + res.removed_records > 0 {
                    report.tables_changed.push(name.clone());
                }
                report.records_changed += res.changed_records;
                report.records_added += res.new_records;
                report.records_removed += res.removed_records;
                removed_aliases.extend(res.alias_removed.into_iter().map(|(a, k)| (format!("{name}:{a}"), k)));
                added_aliases.extend(res.alias_added.into_iter().map(|(a, k)| (format!("{name}:{a}"), k)));
                bodies.push(Cow::Owned(res.body));
            }
            None => bodies.push(Cow::Borrowed(t.body)),
        }
    }

    // Alias block.
    let hdr = &input.original[..datafile::HEADER_SIZE];
    let has_alias_block = df.aliases.is_some();
    let orig_alias_block = if has_alias_block {
        &input.original[datafile::HEADER_SIZE..datafile::HEADER_SIZE + df.header.alias_size as usize]
    } else {
        &[][..]
    };
    let mut alias_block: Cow<[u8]> = Cow::Borrowed(orig_alias_block);
    let mut alias_count = df.header.alias_count;
    let mut alias_size = df.header.alias_size;
    if !removed_aliases.is_empty() || !added_aliases.is_empty() || (input.force && has_alias_block) {
        ensure!(
            has_alias_block,
            "aliases changed in local data ({} added, {} removed); the alias map lives in the game \
             data file, so new local aliases cannot be stored",
            added_aliases.len(),
            removed_aliases.len()
        );
        // Work on the raw (ANSI) bytes so existing non-ASCII aliases are kept exactly; changed
        // aliases must be ASCII since the record XML holds Unicode, not the client's code page.
        for (a, _) in removed_aliases.iter().chain(&added_aliases) {
            ensure!(a.is_ascii(), "changing the non-ASCII alias {a:?} isn't supported (the client stores aliases in its ANSI code page)");
        }
        let removed: HashSet<(Vec<u8>, u64)> =
            removed_aliases.iter().map(|(a, k)| (a.as_bytes().to_vec(), *k)).collect();
        let ta = std::time::Instant::now();
        let mut list: Vec<(Vec<u8>, u64)> = parse_alias_bytes(orig_alias_block)?;
        if !removed.is_empty() {
            list.retain(|e| !removed.contains(e));
        }
        let mut extra = Vec::new();
        {
            let wanted: HashMap<&[u8], u64> = added_aliases.iter().map(|(a, k)| (a.as_bytes(), *k)).collect();
            let mut present = HashSet::new();
            for (a, old) in &list {
                if let Some(&k) = wanted.get(a.as_slice()) {
                    ensure!(*old == k, "alias {:?} already belongs to another record (key {old:#x})", String::from_utf8_lossy(a));
                    present.insert(a.as_slice());
                }
            }
            for (a, k) in &added_aliases {
                if !present.contains(a.as_bytes()) {
                    extra.push((a.as_bytes().to_vec(), *k));
                }
            }
        }
        list.extend(extra);
        report.aliases_changed = removed_aliases.len() + added_aliases.len();
        phase!(ta, "  alias: read + apply changes");
        let ta = std::time::Instant::now();
        let (block, nodes) = build_alias_block(&list)?;
        phase!(ta, "  alias: build trie");
        let ta = std::time::Instant::now();
        // Check the client's lookup finds every alias.
        let bad: Vec<String> = list
            .par_iter()
            .filter(|(a, k)| alias_lookup(&block, a) != Some(*k))
            .map(|(a, _)| String::from_utf8_lossy(a).into_owned())
            .collect();
        phase!(ta, "  alias: self-check");
        ensure!(bad.is_empty(), "alias map self-check failed for {} aliases, e.g. {:?}", bad.len(), &bad[..bad.len().min(3)]);
        alias_size = block.len() as u64;
        alias_count = nodes;
        alias_block = Cow::Owned(block);
    }
    if !has_alias_block {
        if let Some(g) = input.game_data {
            // Local data mirrors the game data's alias fields.
            alias_size = g.header.alias_size;
            alias_count = g.header.alias_count;
        }
    }

    phase!(t0, "alias block");
    let t0 = std::time::Instant::now();
    // Assemble.
    let total: u64 = bodies.iter().map(|b| b.len() as u64 + 7).sum();
    let max_body = bodies.iter().map(|b| b.len() as u64).max().unwrap_or(0);
    let mut out = Vec::with_capacity(input.original.len());
    out.extend_from_slice(hdr);
    out[0x11..0x19].copy_from_slice(&total.to_le_bytes());
    out[0x21..0x29].copy_from_slice(&alias_size.to_le_bytes());
    out[0x29..0x31].copy_from_slice(&alias_count.to_le_bytes());
    out[0x31..0x39].copy_from_slice(&alias_size.max(max_body).to_le_bytes());
    out.extend_from_slice(&alias_block);
    for (t, b) in df.tables.iter().zip(&bodies) {
        out.push(t.kind);
        out.extend_from_slice(&t.ty.to_le_bytes());
        out.extend_from_slice(&t.major.to_le_bytes());
        out.extend_from_slice(&t.minor.to_le_bytes());
        out.extend_from_slice(&u32::try_from(b.len()).context("table larger than 4 GiB")?.to_le_bytes());
        out.extend_from_slice(b);
    }
    // The result must parse.
    DataFile::parse(&out).context("rebuilt file does not parse")?;
    phase!(t0, "assemble + parse check");
    report.tables_changed.sort();
    Ok((out, report))
}
