//! Decoder for `LMXBOSLB` binary XML (the `.xml` entries inside `xml64.dat` / `config64.dat`).
//!
//! Reconstructed from `XmlReaderImpl::IsBinary`, `XmlDocImpl::SerializeFrom`,
//! `XmlNodeImpl::serializeFrom`, `XmlElementImpl::serializeFrom`,
//! `XmlTextNodeImpl::serializeFrom`, `string_from_buffer` and `Transcoder::detranscode`.
//!
//! ```text
//! header (80 bytes): [u8;8] "LMXBOSLB", u8 version (4), [u8;3], u32 file size, zero padding
//! u8 flag, string document name (the original source path), element root
//! string:  u32 length (UTF-16 units), length*2 bytes run through detranscode three times
//! element: u32 attr count, (string name, string value) * count, node
//! text:    string text, node
//! node:    u8 flag, string name, u32 child count, u32 line number,
//!          child * count: u32 kind (1 = element, 2 = text), element | text
//! ```
//! Whitespace between elements is stored as text nodes, so writing every node verbatim
//! reproduces the original layout. Comments are not stored.
//!
//! Every node flag seen in shipped files is 1, text nodes are named `text`, and line numbers
//! are where an element starts / where a text run's first non-newline character is.
//! Comments are restored as empty `<!---->` placeholders so [`encode`] rebuilds identical files.

use std::fmt::Write as _;
use std::sync::OnceLock;

use anyhow::{Context, Result, bail, ensure};

pub const MAGIC: &[u8; 8] = b"LMXBOSLB";
pub const VERSION: u8 = 4;
const HEADER_SIZE: usize = 80;
const MAX_DEPTH: usize = 1024;

/// `Transcoder::getCipherKeys`.
const KEY: [u8; 14] = [0xF0, 0xC8, 0xBA, 0xAA, 0x12, 0x1F, 0x82, 0x9F, 0xAC, 0x18, 0x54, 0x21, 0x8A, 0x3A];

/// Bit shuffle used by `detranscode` (swap within 0x33 groups, rotate, re-interleave).
fn mix(x: u8) -> u8 {
    let y = (x ^ ((x ^ x.rotate_left(4)) & 0x33)).rotate_left(1);
    (y & 0x55) | (y.rotate_left(2) & 0xAA)
}

/// Per-position lookup tables for three `detranscode` passes.
fn table() -> &'static [[u8; 256]; 14] {
    static T: OnceLock<[[u8; 256]; 14]> = OnceLock::new();
    T.get_or_init(|| {
        let mut t = [[0u8; 256]; 14];
        for (i, row) in t.iter_mut().enumerate() {
            let k = mix(KEY[i]);
            for (b, out) in row.iter_mut().enumerate() {
                let mut v = b as u8;
                for _ in 0..3 {
                    v = mix(v ^ k);
                }
                *out = v;
            }
        }
        t
    })
}

pub fn is_binary_xml(data: &[u8]) -> bool {
    data.len() > HEADER_SIZE && &data[..8] == MAGIC
}

struct Reader<'a> {
    d: &'a [u8],
    p: usize,
}

impl Reader<'_> {
    fn u8(&mut self) -> Result<u8> {
        let v = *self.d.get(self.p).with_context(|| format!("truncated at {:#x}", self.p))?;
        self.p += 1;
        Ok(v)
    }

    fn u32(&mut self) -> Result<u32> {
        let b = self.d.get(self.p..self.p + 4).with_context(|| format!("truncated at {:#x}", self.p))?;
        self.p += 4;
        Ok(u32::from_le_bytes(b.try_into().unwrap()))
    }

    fn string(&mut self) -> Result<String> {
        let n = self.u32()? as usize;
        let len = n.checked_mul(2).context("string length overflow")?;
        let raw = self
            .d
            .get(self.p..self.p + len)
            .with_context(|| format!("string of {n} chars at {:#x} past end", self.p))?;
        self.p += len;
        let t = table();
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .enumerate()
            .map(|(j, c)| u16::from_le_bytes([t[(2 * j) % 14][c[0] as usize], t[(2 * j + 1) % 14][c[1] as usize]]))
            .collect();
        Ok(String::from_utf16_lossy(&units))
    }
}

fn escape(s: &str, attr: bool, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if attr => out.push_str("&quot;"),
            '\n' if attr => out.push_str("&#10;"),
            // Always escaped: XML parsers turn a literal CR (or CRLF) into LF, text included.
            '\r' => out.push_str("&#13;"),
            '\t' if attr => out.push_str("&#9;"),
            c => out.push(c),
        }
    }
}

/// Text output that tracks its current line so original line numbers can be kept.
///
/// The source files had comments, which the binary format drops; the whitespace around them
/// survives as separate (adjacent) text nodes and later line numbers still count the comment's
/// lines. An empty `<!---->` (holding the missing newlines) is written where a comment was, so
/// [`encode`] rebuilds the same nodes and line numbers.
struct Out {
    s: String,
    line: u32,
    last_was_text: bool,
}

impl Out {
    fn gap(&mut self, newlines: u32) {
        self.s.push_str("<!--");
        for _ in 0..newlines {
            self.s.push('\n');
        }
        self.s.push_str("-->");
        self.line += newlines;
    }
}

/// A text node's stored line is, in almost all shipped files, the line of its first non-newline
/// character: the line it starts on plus its leading newlines. The build tool parsed with
/// libxml2's streaming reader, whose chunking occasionally records a later line (12 of 3,209 NA
/// files differ from this rule in one text node's line, which only feeds error messages).
fn text_line_bias(s: &str) -> u32 {
    s.bytes().take_while(|&b| b == b'\n').count() as u32
}

/// Node tail before the children: flag, name, child count, line.
fn node_head(r: &mut Reader) -> Result<(String, u32, u32)> {
    let _flag = r.u8()?;
    let name = r.string()?;
    let count = r.u32()?;
    let line = r.u32()?;
    Ok((name, count, line))
}

fn children(r: &mut Reader, depth: usize, count: u32, o: &mut Out) -> Result<()> {
    for _ in 0..count {
        match r.u32()? {
            1 => element(r, depth + 1, o, false)?,
            2 => text(r, depth + 1, o)?,
            // The client allocates nothing for other kinds and moves on.
            _ => {}
        }
    }
    Ok(())
}

fn element(r: &mut Reader, depth: usize, o: &mut Out, root: bool) -> Result<()> {
    ensure!(depth < MAX_DEPTH, "element nesting deeper than {MAX_DEPTH}");
    let n = r.u32()? as usize;
    let mut attrs = Vec::with_capacity(n.min(4096));
    for _ in 0..n {
        attrs.push((r.string()?, r.string()?));
    }
    let (name, count, line) = node_head(r)?;
    if root {
        // Prolog whitespace is not part of the tree: put the root on its original line.
        while o.line < line {
            o.s.push('\n');
            o.line += 1;
        }
    } else if o.line < line {
        o.gap(line - o.line);
    }
    o.last_was_text = false;
    let _ = write!(o.s, "<{name}");
    for (k, v) in &attrs {
        let _ = write!(o.s, " {k}=\"");
        escape(v, true, &mut o.s);
        o.s.push('"');
    }
    if count == 0 {
        o.s.push_str("/>");
    } else {
        o.s.push('>');
        children(r, depth, count, o)?;
        let _ = write!(o.s, "</{name}>");
    }
    o.last_was_text = false;
    Ok(())
}

fn text(r: &mut Reader, depth: usize, o: &mut Out) -> Result<()> {
    ensure!(depth < MAX_DEPTH, "text nesting deeper than {MAX_DEPTH}");
    let s = r.string()?;
    let (_name, count, line) = node_head(r)?;
    let newlines = s.matches('\n').count() as u32;
    let start = line.saturating_sub(text_line_bias(&s));
    if o.last_was_text || o.line < start {
        o.gap(start.saturating_sub(o.line));
    }
    escape(&s, false, &mut o.s);
    o.line += newlines;
    o.last_was_text = true;
    children(r, depth, count, o)
}

pub struct Decoded {
    /// Original source path recorded by the build tool.
    pub source: String,
    pub xml: String,
}

pub fn decode(data: &[u8]) -> Result<Decoded> {
    ensure!(is_binary_xml(data), "not an LMXBOSLB file");
    if data[8] != VERSION {
        bail!("unsupported binary XML version {}", data[8]);
    }
    let size = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    ensure!(size == data.len(), "header size {size} != file size {}", data.len());

    let mut r = Reader { d: data, p: HEADER_SIZE };
    let _flag = r.u8()?;
    let source = r.string()?;
    let mut o = Out {
        s: String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>"),
        line: 1,
        last_was_text: false,
    };
    element(&mut r, 0, &mut o, true)?;
    o.s.push('\n');
    ensure!(r.p == data.len(), "{} trailing bytes", data.len() - r.p);
    Ok(Decoded { source, xml: o.s })
}

/// Inverse of [`table`]: per-position byte maps that undo three `detranscode` passes.
fn inverse_table() -> &'static [[u8; 256]; 14] {
    static T: OnceLock<[[u8; 256]; 14]> = OnceLock::new();
    T.get_or_init(|| {
        let fwd = table();
        let mut inv = [[0u8; 256]; 14];
        for (i, row) in fwd.iter().enumerate() {
            for (b, &v) in row.iter().enumerate() {
                inv[i][v as usize] = b as u8;
            }
        }
        inv
    })
}

struct Writer {
    out: Vec<u8>,
    /// Byte offsets of every newline in the source, for line numbers.
    newlines: Vec<usize>,
}

impl Writer {
    fn u8(&mut self, v: u8) {
        self.out.push(v);
    }

    fn u32(&mut self, v: u32) {
        self.out.extend_from_slice(&v.to_le_bytes());
    }

    fn string(&mut self, s: &str) {
        let units: Vec<u16> = s.encode_utf16().collect();
        self.u32(units.len() as u32);
        let inv = inverse_table();
        for (j, u) in units.iter().enumerate() {
            let [lo, hi] = u.to_le_bytes();
            self.out.push(inv[(2 * j) % 14][lo as usize]);
            self.out.push(inv[(2 * j + 1) % 14][hi as usize]);
        }
    }

    /// 1-based line of a byte offset in the source.
    fn line_at(&self, pos: usize) -> u32 {
        self.newlines.partition_point(|&p| p < pos) as u32 + 1
    }

    /// Common node tail: flag, name, children (elements and text only), line number.
    fn node_tail(&mut self, node: roxmltree::Node, name: &str, line: u32, depth: usize) -> Result<()> {
        let children: Vec<_> = node.children().filter(|c| c.is_element() || c.is_text()).collect();
        self.u8(1);
        self.string(name);
        self.u32(children.len() as u32);
        self.u32(line);
        for c in children {
            if c.is_element() {
                self.u32(1);
                self.element(c, depth + 1)?;
            } else {
                self.u32(2);
                self.text(c, depth + 1)?;
            }
        }
        Ok(())
    }

    fn element(&mut self, node: roxmltree::Node, depth: usize) -> Result<()> {
        ensure!(depth < MAX_DEPTH, "element nesting deeper than {MAX_DEPTH}");
        let attrs: Vec<_> = node.attributes().collect();
        self.u32(attrs.len() as u32);
        for a in &attrs {
            self.string(a.name());
            self.string(a.value());
        }
        // An element's line is where its start tag begins.
        let line = self.line_at(node.range().start);
        self.node_tail(node, node.tag_name().name(), line, depth)
    }

    fn text(&mut self, node: roxmltree::Node, depth: usize) -> Result<()> {
        let text = node.text().unwrap_or("");
        self.string(text);
        let line = self.line_at(node.range().start) + text_line_bias(text);
        self.node_tail(node, "text", line, depth)
    }
}

/// Encodes text XML into `LMXBOSLB` binary XML. `source` is the document name stored in the
/// file (the client records the source path there; it is not used for anything).
pub fn encode(xml: &str, source: &str) -> Result<Vec<u8>> {
    let opts = roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() };
    let doc = roxmltree::Document::parse_with_options(xml, opts).context("parsing XML")?;
    let newlines = xml.bytes().enumerate().filter(|&(_, b)| b == b'\n').map(|(i, _)| i).collect();
    let mut w = Writer { out: vec![0u8; HEADER_SIZE], newlines };
    w.out[..8].copy_from_slice(MAGIC);
    w.out[8] = VERSION;
    w.u8(1);
    w.string(source);
    w.element(doc.root_element(), 0)?;
    let size = u32::try_from(w.out.len()).context("binary XML larger than 4 GiB")?;
    w.out[12..16].copy_from_slice(&size.to_le_bytes());
    Ok(w.out)
}

/// Original document name of a binary XML file, without decoding the whole tree.
pub fn source_name(data: &[u8]) -> Result<String> {
    ensure!(is_binary_xml(data), "not an LMXBOSLB file");
    let mut r = Reader { d: data, p: HEADER_SIZE };
    r.u8()?;
    r.string()
}
