//! Blade & Soul `UOSEDALB` data pack archives (`xml64.dat`, `config64.dat`, `local64.dat`, ...):
//! reading and writing.
//!
//! Reconstructed from `DataPackFile::ReadFromFile`, `DataPackFile::LoadFileContents` and
//! `PackEnc::Initialize` (PackerLib) in the BNSR client.
//!
//! Layout:
//! ```text
//! 0x00  [u8; 8]   magic "UOSEDALB"
//! 0x08  u8        version (must be 3)
//! 0x09  u64       0
//! 0x11  u64       sum of entry sizes before encryption (compressed size, or size if stored)
//! 0x19  u64       file count
//! 0x21  u8        file table is zlib-compressed
//! 0x22  u8        file table is AES-encrypted
//! 0x23  [u8; 190] padding (random in shipped archives; not read by the client)
//! 0xE1  u64       stored file table size
//! 0xE9  u64       uncompressed file table size
//! 0xF1  [u8; n]   file table (zlib, then AES-128-ECB, zero padded to 16 bytes)
//!       u64       contents offset (absolute; equals the position right after this field)
//!       entry data, back to back in table order
//! ```
//! Each table record: `u64 name_len` (UTF-16 units), `name` (UTF-16LE), 96-byte [`Entry`]
//! (`u8 2, u8 compressed, u8 encrypted, u8 0, u64 size, u64 compressed size, u64 encrypted size,
//! u64 offset`, zeros). Entries are sorted by name (the client keeps them in a `std::map`).
//! Entry data is zlib-compressed, then AES-128-ECB encrypted with zero padding to 16 bytes.

use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use aes::Aes128;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray};
use anyhow::{Context, Result, bail, ensure};
use flate2::write::ZlibEncoder;
use flate2::{Compression, Decompress, FlushDecompress, Status};
use rayon::prelude::*;

pub const MAGIC: &[u8; 8] = b"UOSEDALB";
pub const VERSION: u8 = 3;
const HEADER_SIZE: usize = 0xE1;
const PADDING: std::ops::Range<usize> = 0x23..HEADER_SIZE;
const ENTRY_SIZE: usize = 96;
/// `PackFile`'s constructor default for the first record byte; every shipped entry has it.
const ENTRY_FLAG0: u8 = 2;

/// Key constants of the BNSR clients seen so far (NA 0.5.10702.1, NEO 0.8.10262.25, the PDB
/// build). Only a fallback: the schema read from a client exe carries its own (`PackKey`).
pub const DEFAULT_KEY_DWORDS: [u32; 4] = [0xA688A44D, 0xB172E487, 0x02EB7800, 0xBBA61F8E];
pub const DEFAULT_KEY_BYTES: [u8; 4] = [0x5A, 0x12, 0xAA, 0x24];

/// `PackEnc::Initialize`: key[i] = bytes[i & 3] ^ (dwords[i & 3] >> (i % 24)).
pub fn derive_key_from(dwords: &[u32; 4], bytes: &[u8; 4]) -> [u8; 16] {
    std::array::from_fn(|i| bytes[i & 3] ^ (dwords[i & 3] >> (i % 24)) as u8)
}

pub fn default_key() -> [u8; 16] {
    derive_key_from(&DEFAULT_KEY_DWORDS, &DEFAULT_KEY_BYTES)
}

pub fn parse_key(hex: &str) -> Result<[u8; 16]> {
    let hex: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    ensure!(hex.len() == 32, "key must be 32 hex digits, got {}", hex.len());
    let mut key = [0u8; 16];
    for (i, k) in key.iter_mut().enumerate() {
        *k = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).context("key is not hex")?;
    }
    Ok(key)
}

pub fn key_hex(key: &[u8; 16]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Clone)]
pub struct Header {
    pub version: u8,
    pub file_count: u64,
    pub table_compressed: bool,
    pub table_encrypted: bool,
    /// The 190 padding bytes, kept so a repack can reproduce them.
    pub padding: Vec<u8>,
}

/// The 96-byte `PackFile` record that follows each name in the file table.
#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub compressed: bool,
    pub encrypted: bool,
    pub size: u64,
    pub compressed_size: u64,
    pub encrypted_size: u64,
    /// Relative to [`Archive::contents_offset`].
    pub offset: u64,
}

impl Entry {
    /// Number of bytes stored on disk (`LoadFileContents` picks the outermost layer).
    pub fn stored_size(&self) -> u64 {
        if self.encrypted {
            self.encrypted_size
        } else if self.compressed {
            self.compressed_size
        } else {
            self.size
        }
    }
}

pub struct Archive {
    file: File,
    cipher: Aes128,
    pub header: Header,
    pub contents_offset: u64,
    pub entries: Vec<Entry>,
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn read_u64(r: &mut impl Read) -> Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

impl Archive {
    pub fn open(path: &Path, key: &[u8; 16]) -> Result<Self> {
        let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let file_len = file.metadata()?.len();

        let mut hdr = [0u8; HEADER_SIZE];
        file.read_exact(&mut hdr).context("reading header")?;
        ensure!(&hdr[..8] == MAGIC, "bad magic (expected UOSEDALB)");
        let header = Header {
            version: hdr[8],
            file_count: u64_at(&hdr, 0x19),
            table_compressed: hdr[0x21] != 0,
            table_encrypted: hdr[0x22] != 0,
            padding: hdr[PADDING].to_vec(),
        };
        ensure!(header.version == VERSION, "unsupported version {}", header.version);

        let table_size = read_u64(&mut file)?;
        let table_unc_size = read_u64(&mut file)?;
        ensure!(table_size <= file_len, "file table size {table_size} exceeds file");
        let mut table = vec![0u8; table_size as usize];
        file.read_exact(&mut table).context("reading file table")?;

        let cipher = Aes128::new(&GenericArray::from(*key));
        if header.table_encrypted {
            decrypt_in_place(&cipher, &mut table);
        }
        if header.table_compressed {
            table = inflate(&table, table_unc_size as usize).with_context(|| {
                format!("file table did not decrypt with key {} (wrong key for this client?)", key_hex(key))
            })?;
        }

        let contents_offset = read_u64(&mut file)?;
        let pos = file.stream_position()?;
        ensure!(contents_offset == pos, "contents offset {contents_offset:#x} != table end {pos:#x}");

        let entries = parse_table(&table, header.file_count)?;
        Ok(Self { file, cipher, header, contents_offset, entries })
    }

    /// `DataPackFile::LoadFileContents`: read → AES-ECB decrypt → zlib inflate.
    pub fn read(&mut self, e: &Entry) -> Result<Vec<u8>> {
        self.file.seek(SeekFrom::Start(self.contents_offset + e.offset))?;
        let mut buf = vec![0u8; e.stored_size() as usize];
        self.file.read_exact(&mut buf).with_context(|| format!("reading {}", e.name))?;

        if e.encrypted {
            decrypt_in_place(&self.cipher, &mut buf);
        }
        if e.compressed {
            let input = &buf[..(e.compressed_size as usize).min(buf.len())];
            buf = inflate(input, e.size as usize).with_context(|| format!("inflating {}", e.name))?;
        } else {
            // Encrypted-only data is block padded.
            buf.truncate(e.size as usize);
        }
        ensure!(buf.len() as u64 == e.size, "{}: got {} bytes, expected {}", e.name, buf.len(), e.size);
        Ok(buf)
    }
}

fn parse_table(t: &[u8], count: u64) -> Result<Vec<Entry>> {
    let mut entries = Vec::with_capacity(count.min(1 << 20) as usize);
    let mut p = 0usize;
    for i in 0..count {
        ensure!(p + 8 <= t.len(), "file table truncated at record {i}");
        let name_len = u64_at(t, p) as usize;
        p += 8;
        if name_len == 0 {
            // The client skips zero-length names without reading a record.
            continue;
        }
        let name_bytes = name_len.checked_mul(2).context("name length overflow")?;
        ensure!(p + name_bytes + ENTRY_SIZE <= t.len(), "file table truncated at record {i}");
        let units: Vec<u16> =
            t[p..p + name_bytes].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        p += name_bytes;
        let name = String::from_utf16(&units).context("file name is not valid UTF-16")?;
        let r = &t[p..p + ENTRY_SIZE];
        p += ENTRY_SIZE;
        entries.push(Entry {
            name,
            compressed: r[1] != 0,
            encrypted: r[2] != 0,
            size: u64_at(r, 4),
            compressed_size: u64_at(r, 12),
            encrypted_size: u64_at(r, 20),
            offset: u64_at(r, 28),
        });
    }
    Ok(entries)
}

fn decrypt_in_place(cipher: &Aes128, data: &mut [u8]) {
    for block in data.chunks_exact_mut(16) {
        cipher.decrypt_block(GenericArray::from_mut_slice(block));
    }
}

/// Zero-pads to a multiple of 16 and encrypts with AES-128-ECB.
fn encrypt_padded(cipher: &Aes128, mut data: Vec<u8>) -> Vec<u8> {
    data.resize(data.len().div_ceil(16) * 16, 0);
    for block in data.chunks_exact_mut(16) {
        cipher.encrypt_block(GenericArray::from_mut_slice(block));
    }
    data
}

fn inflate(input: &[u8], expected: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(expected);
    let mut z = Decompress::new(true);
    match z.decompress_vec(input, &mut out, FlushDecompress::Finish)? {
        Status::StreamEnd => Ok(out),
        s => bail!("zlib stream incomplete ({s:?}, {} of {expected} bytes)", out.len()),
    }
}

fn deflate(input: &[u8]) -> Result<Vec<u8>> {
    let mut z = ZlibEncoder::new(Vec::with_capacity(input.len() / 4), Compression::default());
    z.write_all(input)?;
    Ok(z.finish()?)
}

/// One file to store in a new archive.
pub struct NewEntry {
    /// Archive path, backslash separated (e.g. `text\textdata.subtitle.x16`).
    pub name: String,
    pub data: Vec<u8>,
    pub compressed: bool,
    pub encrypted: bool,
}

pub struct WriteOptions {
    pub key: [u8; 16],
    pub table_compressed: bool,
    pub table_encrypted: bool,
    /// 190 bytes of header padding; zeros when `None`.
    pub padding: Option<Vec<u8>>,
}

/// Writes a `UOSEDALB` archive. Entries are sorted by name (UTF-16 order, as the client's
/// `std::map<std::wstring>` iterates them); compression and encryption run in parallel.
/// Returns the number of bytes written.
pub fn write_archive(path: &Path, mut entries: Vec<NewEntry>, opts: &WriteOptions) -> Result<u64> {
    entries.sort_by(|a, b| a.name.encode_utf16().cmp(b.name.encode_utf16()));
    for w in entries.windows(2) {
        ensure!(w[0].name != w[1].name, "duplicate entry {}", w[0].name);
    }
    let cipher = Aes128::new(&GenericArray::from(opts.key));

    // (stored bytes, compressed size, encrypted size)
    let encoded: Vec<(Vec<u8>, u64, u64)> = entries
        .par_iter()
        .map(|e| -> Result<_> {
            let mut data = if e.compressed { deflate(&e.data)? } else { e.data.clone() };
            let compressed_size = if e.compressed { data.len() as u64 } else { 0 };
            let mut encrypted_size = 0;
            if e.encrypted {
                data = encrypt_padded(&cipher, data);
                encrypted_size = data.len() as u64;
            }
            Ok((data, compressed_size, encrypted_size))
        })
        .collect::<Result<_>>()?;

    let mut table = Vec::new();
    let (mut offset, mut pre_encrypt_total) = (0u64, 0u64);
    for (e, (stored, csize, esize)) in entries.iter().zip(&encoded) {
        let units: Vec<u16> = e.name.encode_utf16().collect();
        ensure!(!units.is_empty(), "empty entry name");
        table.extend_from_slice(&(units.len() as u64).to_le_bytes());
        for u in &units {
            table.extend_from_slice(&u.to_le_bytes());
        }
        let mut r = [0u8; ENTRY_SIZE];
        r[0] = ENTRY_FLAG0;
        r[1] = e.compressed as u8;
        r[2] = e.encrypted as u8;
        r[4..12].copy_from_slice(&(e.data.len() as u64).to_le_bytes());
        r[12..20].copy_from_slice(&csize.to_le_bytes());
        r[20..28].copy_from_slice(&esize.to_le_bytes());
        r[28..36].copy_from_slice(&offset.to_le_bytes());
        table.extend_from_slice(&r);
        offset += stored.len() as u64;
        pre_encrypt_total += if e.compressed { *csize } else { e.data.len() as u64 };
    }
    let table_unc_size = table.len() as u64;
    if opts.table_compressed {
        table = deflate(&table)?;
    }
    if opts.table_encrypted {
        table = encrypt_padded(&cipher, table);
    }

    let mut hdr = [0u8; HEADER_SIZE];
    hdr[..8].copy_from_slice(MAGIC);
    hdr[8] = VERSION;
    hdr[0x11..0x19].copy_from_slice(&pre_encrypt_total.to_le_bytes());
    hdr[0x19..0x21].copy_from_slice(&(entries.len() as u64).to_le_bytes());
    hdr[0x21] = opts.table_compressed as u8;
    hdr[0x22] = opts.table_encrypted as u8;
    if let Some(p) = &opts.padding {
        ensure!(p.len() == PADDING.len(), "header padding must be {} bytes", PADDING.len());
        hdr[PADDING].copy_from_slice(p);
    }

    let file = File::create(path).with_context(|| format!("creating {}", path.display()))?;
    let mut w = BufWriter::with_capacity(1 << 20, file);
    w.write_all(&hdr)?;
    w.write_all(&(table.len() as u64).to_le_bytes())?;
    w.write_all(&table_unc_size.to_le_bytes())?;
    w.write_all(&table)?;
    let contents_offset = (HEADER_SIZE + 16 + table.len() + 8) as u64;
    w.write_all(&contents_offset.to_le_bytes())?;
    for (stored, _, _) in &encoded {
        w.write_all(stored)?;
    }
    w.flush()?;
    Ok(contents_offset + offset)
}
