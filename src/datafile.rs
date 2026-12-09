//! Reader for `TADBOSLB` binary data files (`datafile64.bin`, `localfile64.bin`).
//!
//! Reconstructed from `BinaryDataFile::readFromMem`, `DrAliasMapImpl::ReadFromBuffer`,
//! `DrAutoKeyTable::ReadFromBuffer`, `DrMultiKeyTable::ReadFromBuffer`,
//! `DrCacheData::ReadFromBuffer`/`decompressChunk` and `DrElReaderImpl::RelocateAddress`.
//!
//! ```text
//! header (119 bytes, packed)
//!   0x00 [u8;8] "TADBOSLB"   0x08 u8 version (6)   0x09 u64 game version (4×u16)
//!   0x11 u64 total table size   0x19 u64 table count   0x21 u64 alias size   0x29 u64 alias count
//!   0x31 u64 max buffer size    0x39 i32 save time     0x3d u8 compressed     0x3e u8 encrypted
//!   0x3f [u8;56] reserved
//! alias map (game data only; absent in local data)
//!   u64 root index, u32 node count, node[count] {u64 string offset, u64 data}, u32 pool size, pool
//!   data bit0 = leaf: key = data >> 1; else children = [bits 1..31, bits 32..63] (inclusive)
//!   alias = concatenation of node strings along the path ("table:alias")
//! table × count
//!   u8 kind (1 = auto key, 2 = multi key), u16 table type, u16 major, u16 minor, u32 size, body
//! body
//!   u8 useCache
//!   useCache == 0: count (u64 auto / u32 multi), u32 tableSize, u32 extraSize, u8 lowMem,
//!                  records[tableSize], extra[extraSize]      string ptr = extra + stored offset
//!   useCache == 1: u32 chunkCount, u16 idOffset, chunk × chunkCount:
//!                  u64 startId, u64 endId, u16 zsize, zlib[zsize], u16 rawSize, u32 elCount,
//!                  u16 elOffsets[elCount]                    string ptr = el + el.size + stored
//!   then (newer DataReader, tableimpl.cpp; all-zero / absent in older data) variant section:
//!     u32 keyCount, u32 recordCount, u32 recordsSize, u32 extraSize, u32 tagCount,
//!     records[recordsSize], extra[extraSize], u8 tags[tagCount],
//!     keyCount × { u64 key, u8 n, n × { u8 tag, u32 recordIndex } }
//!     Variant records are per-publisher overrides (tags are `publisher` values, e.g.
//!     NCK_NEO_GOLD in the NEO client); strings resolve against the section's own extra buffer.
//! record ("DrEl"): u8 type (0xFF = empty), u8 pad, i16 subtype, u16 size, fields...
//! ```

use std::collections::HashMap;

use rustc_hash::FxHashMap;

use anyhow::{Context, Result, bail, ensure};
use flate2::{Decompress, FlushDecompress, Status};

pub const MAGIC: &[u8; 8] = b"TADBOSLB";
pub const HEADER_SIZE: usize = 119;

#[allow(dead_code)] // parsed for completeness / debugging
#[derive(Debug, Clone)]
pub struct Header {
    pub version: u8,
    pub game_version: [u16; 4],
    pub total_table_size: u64,
    pub table_count: u64,
    pub alias_size: u64,
    pub alias_count: u64,
    pub max_buffer_size: u64,
    pub save_time: i32,
    pub compressed: bool,
    pub encrypted: bool,
}

pub struct TableBlob<'a> {
    /// 1 = DrAutoKeyTable, 2 = DrMultiKeyTable.
    pub kind: u8,
    pub ty: i16,
    pub major: i16,
    pub minor: i16,
    pub body: &'a [u8],
}

pub struct DataFile<'a> {
    pub header: Header,
    /// `None` for local (language) data, which reuses the game data's alias map.
    pub aliases: Option<Vec<(String, u64)>>,
    pub tables: Vec<TableBlob<'a>>,
}

fn rd<const N: usize>(b: &[u8], off: usize) -> Result<[u8; N]> {
    b.get(off..off + N)
        .map(|s| s.try_into().unwrap())
        .with_context(|| format!("read of {N} bytes at {off:#x} past end ({:#x})", b.len()))
}
fn u16_(b: &[u8], o: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(rd(b, o)?))
}
fn u32_(b: &[u8], o: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(rd(b, o)?))
}
fn u64_(b: &[u8], o: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(rd(b, o)?))
}

impl<'a> DataFile<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        ensure!(data.len() >= HEADER_SIZE && &data[..8] == MAGIC, "not a TADBOSLB file");
        let gv = u64_(data, 0x09)?;
        let header = Header {
            version: data[8],
            game_version: [gv as u16, (gv >> 16) as u16, (gv >> 32) as u16, (gv >> 48) as u16],
            total_table_size: u64_(data, 0x11)?,
            table_count: u64_(data, 0x19)?,
            alias_size: u64_(data, 0x21)?,
            alias_count: u64_(data, 0x29)?,
            max_buffer_size: u64_(data, 0x31)?,
            save_time: u32_(data, 0x39)? as i32,
            compressed: data[0x3d] != 0,
            encrypted: data[0x3e] != 0,
        };
        if header.compressed || header.encrypted {
            bail!("compressed/encrypted TADBOSLB files are not supported (no sample seen)");
        }

        // Game data carries the alias map; local data copies the header but omits it.
        // The client is told which one it is loading; we detect it by which layout
        // consumes the file exactly.
        let with_alias = HEADER_SIZE + header.alias_size as usize;
        let (aliases, tables) = match Self::walk_tables(data, with_alias, header.table_count) {
            Ok(t) if header.alias_size > 0 => {
                let a = parse_aliases(&data[HEADER_SIZE..with_alias]).context("alias map")?;
                (Some(a), t)
            }
            _ => (None, Self::walk_tables(data, HEADER_SIZE, header.table_count)?),
        };
        Ok(Self { header, aliases, tables })
    }

    fn walk_tables(data: &'a [u8], mut p: usize, count: u64) -> Result<Vec<TableBlob<'a>>> {
        let mut out = Vec::with_capacity(count as usize);
        for i in 0..count {
            let kind = *data.get(p).context("table header past end")?;
            let ty = u16_(data, p + 1)? as i16;
            let major = u16_(data, p + 3)? as i16;
            let minor = u16_(data, p + 5)? as i16;
            let size = u32_(data, p + 7)? as usize;
            p += 11;
            let body = data
                .get(p..p + size)
                .with_context(|| format!("table {i} (type {ty}) body past end"))?;
            out.push(TableBlob { kind, ty, major, minor, body });
            p += size;
        }
        ensure!(p == data.len(), "{} trailing bytes after tables", data.len() - p);
        Ok(out)
    }
}

fn parse_aliases(b: &[u8]) -> Result<Vec<(String, u64)>> {
    let root = u64_(b, 0)?;
    let count = u32_(b, 8)? as usize;
    let nodes_at = 12;
    let pool_at = nodes_at + 16 * count;
    let pool_size = u32_(b, pool_at)? as usize;
    let pool = b.get(pool_at + 4..pool_at + 4 + pool_size).context("alias pool past end")?;
    let node = |i: usize| -> Result<(u64, u64)> {
        ensure!(i < count, "alias node {i} out of range");
        Ok((u64_(b, nodes_at + 16 * i)?, u64_(b, nodes_at + 16 * i + 8)?))
    };
    // Pool strings are ANSI (the client converts with WideCharToMultiByte(CP_ACP)); almost all
    // are ASCII. Non-UTF-8 bytes are mapped 1:1 to U+0000..U+00FF so nothing is lost.
    let cstr = |off: usize| -> Result<std::borrow::Cow<str>> {
        let s = pool.get(off..).context("alias string offset out of range")?;
        let end = s.iter().position(|&c| c == 0).context("unterminated alias string")?;
        let s = &s[..end];
        Ok(match std::str::from_utf8(s) {
            Ok(v) => v.into(),
            Err(_) => s.iter().map(|&b| b as char).collect::<String>().into(),
        })
    };
    let range = |d: u64| (((d as u32) >> 1) as usize, (d >> 32) as usize);

    let mut out = Vec::new();
    let mut stack = vec![(range(root), String::new())];
    while let Some(((start, end), prefix)) = stack.pop() {
        for i in start..=end {
            let (soff, data) = node(i)?;
            let name = format!("{prefix}{}", cstr(soff as usize)?);
            if data & 1 != 0 {
                out.push((name, data >> 1));
            } else {
                stack.push((range(data), name));
            }
        }
    }
    Ok(out)
}

/// A decoded record: its bytes (`size` long) and the buffer its string offsets index into.
pub struct Record<'b> {
    pub el: &'b [u8],
    pub strings: &'b [u8],
}

impl Record<'_> {
    pub fn ty(&self) -> u8 {
        self.el[0]
    }
    pub fn subtype(&self) -> i16 {
        i16::from_le_bytes([self.el[2], self.el[3]])
    }
}

/// An independently decodable slice of a table, so large tables can be split across threads.
pub enum Batch<'a> {
    /// Consecutive plain records (whole records only) sharing one extra buffer.
    /// `variant` marks per-publisher override records from the variant section.
    Plain { records: &'a [u8], extra: &'a [u8], variant: bool },
    /// One zlib chunk of a cached table; `offsets` holds `elCount` u16 record offsets.
    Chunk { index: usize, z: &'a [u8], raw_size: usize, offsets: &'a [u8] },
}

impl Batch<'_> {
    pub fn is_variant(&self) -> bool {
        matches!(self, Batch::Plain { variant: true, .. })
    }
}

/// Validates `count` consecutive records in `records` and appends them as batches.
fn push_plain<'a>(
    out: &mut Vec<Batch<'a>>,
    records: &'a [u8],
    extra: &'a [u8],
    count: usize,
    per_batch: usize,
    variant: bool,
) -> Result<()> {
    let (mut q, mut start) = (0usize, 0usize);
    for i in 0..count {
        let size = u16_(records, q + 4).with_context(|| format!("record {i} header"))? as usize;
        ensure!(size >= 6, "record {i} has size {size}");
        ensure!(q + size <= records.len(), "record {i} past end");
        q += size;
        if (i + 1) % per_batch.max(1) == 0 {
            out.push(Batch::Plain { records: &records[start..q], extra, variant });
            start = q;
        }
    }
    ensure!(q == records.len(), "records end at {q:#x}, table size {:#x}", records.len());
    if start < q {
        out.push(Batch::Plain { records: &records[start..q], extra, variant });
    }
    Ok(())
}

/// Parses the variant section that follows a table body (see module docs) starting at `p`.
/// Older data has no section or an all-zero 20-byte header.
fn push_variants<'a>(out: &mut Vec<Batch<'a>>, b: &'a [u8], p: usize, per_batch: usize) -> Result<()> {
    let rest = b.get(p..).context("table body overrun")?;
    if rest.is_empty() {
        return Ok(());
    }
    let parsed = (|| -> Result<()> {
        let key_count = u32_(rest, 0)? as usize;
        let rec_count = u32_(rest, 4)? as usize;
        let rec_size = u32_(rest, 8)? as usize;
        let extra_size = u32_(rest, 12)? as usize;
        let tag_count = u32_(rest, 16)? as usize;
        let mut q = 20;
        let records = rest.get(q..q + rec_size).context("variant records past end")?;
        q += rec_size;
        let extra = rest.get(q..q + extra_size).context("variant extra past end")?;
        q += extra_size + tag_count;
        for k in 0..key_count {
            let n = *rest.get(q + 8).with_context(|| format!("variant key {k} past end"))? as usize;
            q += 9 + 5 * n;
        }
        ensure!(q == rest.len(), "variant section is {} bytes, parsed {q}", rest.len());
        push_plain(out, records, extra, rec_count, per_batch, true)
    })();
    match parsed {
        Ok(()) => Ok(()),
        // Tolerate zero padding that isn't a well-formed empty header.
        Err(_) if rest.iter().all(|&x| x == 0) => Ok(()),
        Err(e) => Err(e.context(format!("{} bytes after table body", rest.len()))),
    }
}

/// Splits a table into batches of about `per_batch` records (plain tables) or one chunk each
/// (cached tables), then any variant records, validating the overall layout up front.
pub fn batches<'a>(blob: &TableBlob<'a>, per_batch: usize) -> Result<Vec<Batch<'a>>> {
    let b = blob.body;
    ensure!(!b.is_empty(), "empty table body");
    let mut out = Vec::new();
    if b[0] == 0 {
        let (count, p) = match blob.kind {
            // Auto-key count is "max key + 1": the client stores keys 1..count-1 and its
            // loop never reads a record on the final iteration.
            1 => ((u64_(b, 1)? as usize).saturating_sub(1), 9),
            2 => (u32_(b, 1)? as usize, 5),
            k => bail!("unknown table kind {k}"),
        };
        let table_size = u32_(b, p)? as usize;
        let extra_size = u32_(b, p + 4)? as usize;
        let rec_at = p + 9;
        let records = b.get(rec_at..rec_at + table_size).context("records past end")?;
        let extra = b
            .get(rec_at + table_size..rec_at + table_size + extra_size)
            .context("extra buffer past end")?;
        push_plain(&mut out, records, extra, count, per_batch, false)?;
        push_variants(&mut out, b, rec_at + table_size + extra_size, per_batch)?;
    } else {
        let chunk_count = u32_(b, 1)? as usize;
        let mut p = 7; // u8 useCache, u32 chunkCount, u16 idOffset
        for index in 0..chunk_count {
            p += 16; // startId, endId
            let zsize = u16_(b, p)? as usize;
            let z = b.get(p + 2..p + 2 + zsize).context("chunk data past end")?;
            p += 2 + zsize;
            let raw_size = u16_(b, p)? as usize;
            let el_count = u32_(b, p + 2)? as usize;
            p += 6;
            let offsets = b.get(p..p + 2 * el_count).context("chunk offsets past end")?;
            p += 2 * el_count;
            out.push(Batch::Chunk { index, z, raw_size, offsets });
        }
        push_variants(&mut out, b, p, per_batch)?;
    }
    Ok(out)
}

/// Calls `f` for every record in a batch, in file order (empty 0xFF slots are skipped).
pub fn for_each_in_batch(batch: &Batch, mut f: impl FnMut(Record) -> Result<()>) -> Result<()> {
    match batch {
        Batch::Plain { records, extra, .. } => {
            let mut q = 0usize;
            while q < records.len() {
                let size = u16_(records, q + 4)? as usize;
                let el = &records[q..q + size];
                if el[0] != 0xFF {
                    f(Record { el, strings: extra })?;
                }
                q += size;
            }
        }
        Batch::Chunk { index, z, raw_size, offsets } => {
            let raw = inflate(z, *raw_size).with_context(|| format!("chunk {index}"))?;
            for o in offsets.chunks_exact(2) {
                let off = u16::from_le_bytes([o[0], o[1]]) as usize;
                let size = u16_(&raw, off + 4)? as usize;
                let el = raw.get(off..off + size).context("chunk record past end")?;
                f(Record { el, strings: &raw[off + size..] })?;
            }
        }
    }
    Ok(())
}

fn inflate(input: &[u8], expected: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(expected);
    let mut z = Decompress::new(true);
    match z.decompress_vec(input, &mut out, FlushDecompress::Finish)? {
        Status::StreamEnd => Ok(out),
        s => bail!("zlib stream incomplete ({s:?}, {} of {expected} bytes)", out.len()),
    }
}

/// Reverse alias lookup: (table type, record key) -> alias without the `table:` prefix.
/// `table_types` maps schema table names to their type; aliases of unknown tables are dropped.
pub fn alias_index<'a>(
    aliases: &'a [(String, u64)],
    table_types: &HashMap<&str, i16>,
) -> FxHashMap<(i16, u64), &'a str> {
    let mut map: FxHashMap<(i16, u64), &'a str> =
        FxHashMap::with_capacity_and_hasher(aliases.len(), Default::default());
    for (a, k) in aliases {
        if let Some((t, n)) = a.split_once(':') {
            if let Some(&ty) = table_types.get(t) {
                // Several aliases can name one record: keep the smallest, so the output does
                // not depend on the alias map's internal order.
                map.entry((ty, *k)).and_modify(|cur| if n < *cur { *cur = n }).or_insert(n);
            }
        }
    }
    map
}
