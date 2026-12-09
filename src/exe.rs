//! Reads the table schema (`Data::TableDefs`) straight from an unpacked client executable.
//!
//! The shipped `BNSR.exe` is packed (`.ncg*` sections); use an unpacked dump whose data
//! sections hold absolute pointers for its preferred image base.
//!
//! Locating the array:
//! 1. find the UTF-16 table name `abnormalcamera` (always present, alphabetically early);
//! 2. find the `DrTableDef` whose `name` field points at it;
//! 3. find the array slot pointing at that `DrTableDef`, then walk back to the null entry 0.
//!
//! Struct layouts (pack 4), from the PDB build:
//!   DrTableDef  (44): name@0 type@8 major@10 minor@12 el@16 elcount@24 maxid@28 autokey@36 module@40
//!   DrElDef     (52): name@0 type@8 body@12
//!   DrElBodyDef (32): attr@0 sub@8 defaultRecord@16 attrcount@24 subcount@26 size@28 keyoffset@30
//!   DrSubDef    (28): name@0 attr@8 defaultRecord@16 attrcount@24 size@26
//!   DrAttrDef   (84): name@0 type@16 key@17 repeat@18 required@19 defvalue@20 min@28 max@36
//!                     seq@52 seqcount@60 reftable@62 refel@64 deprecated@65 hidden@66
//!                     offset@68 size@70 dynamic@80

use anyhow::{Context, Result, bail, ensure};

use crate::archive::derive_key_from;
use crate::schema::{AttrDef, ElDef, PackKey, Schema, SubDef, TableDef};

const ANCHOR_TABLE: &str = "abnormalcamera";
const TABLEDEF_SIZE: usize = 44;
const ELDEF_SIZE: u64 = 52;
const BODY_SIZE: usize = 32;
const SUBDEF_SIZE: u64 = 28;
const ATTR_SIZE: u64 = 84;

struct Section {
    va: u64,
    vsize: u64,
    raw: u64,
    raw_size: u64,
    executable: bool,
}

struct Image<'a> {
    data: &'a [u8],
    base: u64,
    sections: Vec<Section>,
}

fn le<const N: usize>(b: &[u8], o: usize) -> [u8; N] {
    b[o..o + N].try_into().unwrap()
}

impl<'a> Image<'a> {
    fn parse(data: &'a [u8]) -> Result<Self> {
        ensure!(data.len() > 0x40 && data.starts_with(b"MZ"), "not a PE file");
        let pe = u32::from_le_bytes(le(data, 0x3c)) as usize;
        ensure!(data.get(pe..pe + 4) == Some(b"PE\0\0"), "bad PE signature");
        let nsec = u16::from_le_bytes(le(data, pe + 6)) as usize;
        let opt_size = u16::from_le_bytes(le(data, pe + 20)) as usize;
        let opt = pe + 24;
        ensure!(u16::from_le_bytes(le(data, opt)) == 0x20b, "not a 64-bit PE");
        let base = u64::from_le_bytes(le(data, opt + 24));
        let mut sections = Vec::with_capacity(nsec);
        for i in 0..nsec {
            let s = opt + opt_size + 40 * i;
            let h = data.get(s..s + 40).context("section table past end")?;
            sections.push(Section {
                vsize: u32::from_le_bytes(le(h, 8)) as u64,
                va: base + u32::from_le_bytes(le(h, 12)) as u64,
                raw_size: u32::from_le_bytes(le(h, 16)) as u64,
                raw: u32::from_le_bytes(le(h, 20)) as u64,
                executable: u32::from_le_bytes(le(h, 36)) & 0x2000_0000 != 0,
            });
        }
        Ok(Self { data, base, sections })
    }

    fn file_to_va(&self, off: usize) -> Option<u64> {
        let off = off as u64;
        self.sections
            .iter()
            .find(|s| off >= s.raw && off < s.raw + s.raw_size)
            .map(|s| s.va + (off - s.raw))
    }

    /// Bytes at a virtual address; zero-filled past a section's raw data (.bss).
    fn bytes(&self, va: u64, n: usize) -> Option<Vec<u8>> {
        let s = self
            .sections
            .iter()
            .find(|s| va >= s.va && va + n as u64 <= s.va + s.vsize.max(s.raw_size))?;
        let rel = va - s.va;
        let mut out = vec![0u8; n];
        if rel < s.raw_size {
            let avail = ((s.raw_size - rel) as usize).min(n);
            let start = (s.raw + rel) as usize;
            out[..avail].copy_from_slice(self.data.get(start..start + avail)?);
        }
        Some(out)
    }

    fn q(&self, va: u64) -> Option<u64> {
        self.bytes(va, 8).map(|b| u64::from_le_bytes(le(&b, 0)))
    }

    fn is_ptr(&self, va: u64) -> bool {
        va != 0 && self.sections.iter().any(|s| va >= s.va && va < s.va + s.vsize.max(s.raw_size))
    }

    /// NUL-terminated UTF-16 string; `None` for null/unreadable/empty (as IDA reports them).
    fn wstr(&self, va: u64) -> Option<String> {
        if !self.is_ptr(va) {
            return None;
        }
        let mut units = Vec::new();
        let mut p = va;
        loop {
            let b = self.bytes(p, 2)?;
            let u = u16::from_le_bytes([b[0], b[1]]);
            if u == 0 {
                break;
            }
            units.push(u);
            ensure_len(&units)?;
            p += 2;
        }
        if units.is_empty() { None } else { Some(String::from_utf16_lossy(&units)) }
    }

    /// File offsets of every 8-aligned qword equal to `value`, as virtual addresses.
    fn qword_refs(&self, value: u64) -> Vec<u64> {
        let needle = value.to_le_bytes();
        let mut out = Vec::new();
        for s in &self.sections {
            let start = s.raw as usize;
            let end = (s.raw + s.raw_size).min(self.data.len() as u64) as usize;
            let mut o = start + (8 - start % 8) % 8;
            while o + 8 <= end {
                if self.data[o..o + 8] == needle {
                    out.push(s.va + (o - start) as u64);
                }
                o += 8;
            }
        }
        out
    }
}

fn ensure_len(units: &[u16]) -> Option<()> {
    (units.len() < 4096).then_some(())
}

fn find_tabledefs(img: &Image) -> Result<u64> {
    let mut pat: Vec<u8> = ANCHOR_TABLE.encode_utf16().flat_map(u16::to_le_bytes).collect();
    pat.extend_from_slice(&[0, 0]);
    let hits: Vec<u64> = img
        .data
        .windows(pat.len())
        .enumerate()
        .filter(|(i, w)| i % 2 == 0 && *w == pat.as_slice())
        .filter_map(|(i, _)| img.file_to_va(i))
        .collect();
    if hits.is_empty() {
        bail!(
            "table name {ANCHOR_TABLE:?} not found; the exe looks packed (the shipped BNSR.exe is) \
             — pass an unpacked dump"
        );
    }
    for name_va in hits {
        for tdef in img.qword_refs(name_va) {
            for slot in img.qword_refs(tdef) {
                let mut a = slot;
                while let Some(p) = img.q(a - 8) {
                    if p == 0 || !img.is_ptr(p) || img.q(p).and_then(|n| img.wstr(n)).is_none() {
                        break;
                    }
                    a -= 8;
                }
                if img.q(a - 8) == Some(0) {
                    return Ok(a - 8);
                }
            }
        }
    }
    bail!("found {ANCHOR_TABLE:?} but no Data::TableDefs array referencing it")
}

fn read_attrs(img: &Image, ea: u64, count: i16) -> Result<Vec<AttrDef>> {
    let mut out = Vec::new();
    for i in 0..count.max(0) as u64 {
        let a = ea + i * ATTR_SIZE;
        let b = img.bytes(a, ATTR_SIZE as usize).with_context(|| format!("attr @ {a:#x}"))?;
        let seq = u64::from_le_bytes(le(&b, 52));
        let seqcount = i16::from_le_bytes(le(&b, 60));
        let seqs = if seq != 0 && seqcount > 0 {
            (0..seqcount as u64).map(|j| img.q(seq + 8 * j).and_then(|p| img.wstr(p))).collect()
        } else {
            Vec::new()
        };
        out.push(AttrDef {
            name: img.wstr(u64::from_le_bytes(le(&b, 0))),
            ty: b[16],
            key: b[17] != 0,
            repeat: b[18] as i8,
            required: b[19],
            default: img.wstr(u64::from_le_bytes(le(&b, 20))),
            min: i64::from_le_bytes(le(&b, 28)),
            max: i64::from_le_bytes(le(&b, 36)),
            offset: u16::from_le_bytes(le(&b, 68)),
            size: u16::from_le_bytes(le(&b, 70)),
            seq: seqs,
            reftable: i16::from_le_bytes(le(&b, 62)),
            refel: b[64] as i8,
            deprecated: b[65] != 0,
            hidden: b[66] != 0,
            dynamic: b[80] != 0,
            fast_default: Default::default(),
        });
    }
    Ok(out)
}

fn read_table(img: &Image, tdef: u64) -> Result<TableDef> {
    let b = img.bytes(tdef, TABLEDEF_SIZE).with_context(|| format!("DrTableDef @ {tdef:#x}"))?;
    let el_p = u64::from_le_bytes(le(&b, 16));
    let mut els = Vec::new();
    for i in 0..b[24] as u64 {
        let e = el_p + i * ELDEF_SIZE;
        let eb = img.bytes(e, 20).with_context(|| format!("DrElDef @ {e:#x}"))?;
        let body = u64::from_le_bytes(le(&eb, 12));
        let mut el = ElDef {
            name: img.wstr(u64::from_le_bytes(le(&eb, 0))),
            ty: eb[8],
            size: 0,
            keyoffset: 0,
            attrs: Vec::new(),
            subs: Vec::new(),
        };
        if body != 0 {
            let bb = img.bytes(body, BODY_SIZE).with_context(|| format!("DrElBodyDef @ {body:#x}"))?;
            el.size = u16::from_le_bytes(le(&bb, 28));
            el.keyoffset = u16::from_le_bytes(le(&bb, 30));
            el.attrs = read_attrs(img, u64::from_le_bytes(le(&bb, 0)), i16::from_le_bytes(le(&bb, 24)))?;
            let sub_p = u64::from_le_bytes(le(&bb, 8));
            for s in 0..i16::from_le_bytes(le(&bb, 26)).max(0) as u64 {
                let sd = sub_p + s * SUBDEF_SIZE;
                let sb = img.bytes(sd, SUBDEF_SIZE as usize).with_context(|| format!("DrSubDef @ {sd:#x}"))?;
                el.subs.push(SubDef {
                    name: img.wstr(u64::from_le_bytes(le(&sb, 0))),
                    size: u16::from_le_bytes(le(&sb, 26)),
                    attrs: read_attrs(img, u64::from_le_bytes(le(&sb, 8)), i16::from_le_bytes(le(&sb, 24)))?,
                });
            }
        }
        els.push(el);
    }
    Ok(TableDef {
        name: img.wstr(u64::from_le_bytes(le(&b, 0))).context("table without a name")?,
        ty: i16::from_le_bytes(le(&b, 8)),
        major: i16::from_le_bytes(le(&b, 10)),
        minor: i16::from_le_bytes(le(&b, 12)),
        maxid: u64::from_le_bytes(le(&b, 28)),
        autokey: b[36] != 0,
        module: i32::from_le_bytes(le(&b, 40)),
        els,
    })
}

pub fn schema_from_exe(data: &[u8], module: &str) -> Result<Schema> {
    let img = Image::parse(data)?;
    let arr = find_tabledefs(&img)?;
    let mut tables = Vec::new();
    for i in 1u64.. {
        let p = img.q(arr + 8 * i).unwrap_or(0);
        if !img.is_ptr(p) || img.q(p).and_then(|n| img.wstr(n)).is_none() {
            break;
        }
        tables.push(read_table(&img, p).with_context(|| format!("table #{i}"))?);
    }
    ensure!(!tables.is_empty(), "Data::TableDefs @ {arr:#x} is empty");
    eprintln!(
        "schema: Data::TableDefs @ {arr:#x} (image base {:#x}), {} tables",
        img.base,
        tables.len()
    );
    let pack_key = match find_pack_key(&img) {
        Ok(k) => {
            eprintln!(
                "schema: pack key {} (PackEnc::Initialize @ {}, constants @ {} / {})",
                k.key, k.code, k.dwords_at, k.bytes_at
            );
            Some(k)
        }
        Err(e) => {
            eprintln!("schema: pack key not found ({e:#}); archives will use the built-in key");
            None
        }
    };
    Ok(Schema { module: module.to_string(), tabledefs: format!("{arr:#x}"), pack_key, tables })
}

/// One `[REX] op 84 SIB disp32` memory operand instruction; returns (length, SIB, disp32).
fn mem_insn(d: &[u8], o: usize, opcode: u8) -> Option<(usize, u8, i32)> {
    let (rex, p) = match d.get(o)? {
        0x40..=0x47 => (true, o + 1), // REX without W: 32/8-bit operand
        _ => (false, o),
    };
    if d.get(p)? != &opcode || d.get(p + 1)? != &0x84 {
        return None;
    }
    let sib = *d.get(p + 2)?;
    let disp = i32::from_le_bytes(d.get(p + 3..p + 7)?.try_into().ok()?);
    Some((usize::from(rex) + 7, sib, disp))
}

/// Locates the AES key constants used by `PackEnc::Initialize`:
///
/// ```text
/// mov rX, 0AAAAAAAAAAAAAAABh          ; i % 24 by multiply
/// ...
/// mov eax, [base + idx*4 + dwords]    ; base = image base, disp32 = RVA
/// shr eax, cl
/// xor al,  [idx + base + bytes]
/// ```
/// key[i] = bytes[i & 3] ^ (dwords[i & 3] >> (i % 24)). Registers vary between builds, so only
/// the instruction shapes are matched.
fn find_pack_key(img: &Image) -> Result<PackKey> {
    const DIV24: [u8; 8] = [0xAB, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA];
    let mut found: Vec<PackKey> = Vec::new();
    for s in img.sections.iter().filter(|s| s.executable) {
        let start = s.raw as usize;
        let end = ((s.raw + s.raw_size) as usize).min(img.data.len());
        let d = &img.data[start..end];
        for o in 0..d.len().saturating_sub(2) {
            if d[o] != 0xD3 || d[o + 1] != 0xE8 {
                continue; // shr eax, cl
            }
            // mov eax, [base + idx*4 + disp32] immediately before (8 bytes with REX, 7 without)
            let Some((_, dw_rva)) = [8usize, 7].iter().find_map(|&back| {
                let at = o.checked_sub(back)?;
                mem_insn(d, at, 0x8B).filter(|(len, sib, _)| *len == back && sib >> 6 == 2)
                    .map(|(_, sib, disp)| (sib, disp))
            }) else {
                continue;
            };
            // xor al, [idx + base + disp32] immediately after
            let Some((_, _, by_rva)) =
                mem_insn(d, o + 2, 0x32).filter(|(_, sib, _)| sib >> 6 == 0)
            else {
                continue;
            };
            // The i % 24 reciprocal must be loaded shortly before.
            let window = &d[o.saturating_sub(128)..o];
            if !window.windows(8).any(|w| w == DIV24) {
                continue;
            }
            let (Ok(dw_rva), Ok(by_rva)) = (u64::try_from(dw_rva), u64::try_from(by_rva)) else {
                continue;
            };
            let (dw_va, by_va) = (img.base + dw_rva, img.base + by_rva);
            let (Some(dw), Some(by)) = (img.bytes(dw_va, 16), img.bytes(by_va, 4)) else {
                continue;
            };
            let dwords: [u32; 4] = std::array::from_fn(|i| u32::from_le_bytes(le(&dw, 4 * i)));
            let bytes: [u8; 4] = by.try_into().unwrap();
            let key = derive_key_from(&dwords, &bytes);
            let code_va = s.va + o as u64;
            if !found.iter().any(|k| k.dwords == dwords && k.bytes == bytes) {
                found.push(PackKey {
                    key: key.iter().map(|b| format!("{b:02x}")).collect(),
                    dwords,
                    bytes,
                    dwords_at: format!("{dw_va:#x}"),
                    bytes_at: format!("{by_va:#x}"),
                    code: format!("{code_va:#x}"),
                });
            }
        }
    }
    match found.len() {
        0 => bail!("PackEnc::Initialize key derivation not found"),
        1 => Ok(found.remove(0)),
        n => bail!("{n} different key derivations found; pass the key explicitly"),
    }
}
