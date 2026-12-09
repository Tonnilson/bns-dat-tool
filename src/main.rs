// Many small allocations (records, attributes, alias trie): mimalloc is several times faster
// than the Windows heap here, especially across threads.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod archive;
mod bxml;
mod datafile;
mod decode;
mod exe;
mod manifest;
mod rebuild;
mod schema;

use std::fs;
use std::io::{BufWriter, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use rayon::prelude::*;

use archive::{Archive, NewEntry, WriteOptions};
use manifest::{EntryKind, Manifest, ManifestEntry};
use datafile::DataFile;
use schema::Schema;

/// Blade & Soul data tools: UOSEDALB archives (*.dat), LMXBOSLB binary XML and TADBOSLB
/// table data (*.bin).
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Extract a .dat archive (xml64.dat, config64.dat, local64.dat)
    Extract {
        /// Input .dat archive
        input: PathBuf,
        /// Output directory (default: "<input>.files" next to the input)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// List entries instead of extracting
        #[arg(short, long)]
        list: bool,
        /// Keep binary XML entries as-is instead of decoding them to text XML
        #[arg(long)]
        raw_xml: bool,
        /// Also decode any TADBOSLB table file found in the archive (datafile64.bin,
        /// localfile64.bin) into "<name>\" next to it. Takes an unpacked client exe or schema JSON
        #[arg(short, long)]
        schema: Option<PathBuf>,
        /// Game data file to take aliases from when the archive holds local data (local64.dat)
        #[arg(long)]
        aliases_from: Option<PathBuf>,
        /// Emit zero/empty table fields too
        #[arg(long)]
        all_fields: bool,
        /// AES key (32 hex digits). Default: the key in the -s schema, else the built-in one
        #[arg(long)]
        key: Option<String>,
    },
    /// Build a .dat archive from a directory (as written by `extract`)
    Repack {
        /// Directory to pack (uses its bnsdat.manifest.json when present)
        input: PathBuf,
        /// Output .dat file
        #[arg(short, long)]
        output: PathBuf,
        /// Unpacked client exe or schema JSON: the AES key, and the table definitions used to
        /// rebuild .bin files from edited table XML (the datafile64 folder next to datafile64.bin)
        #[arg(short, long)]
        schema: Option<PathBuf>,
        /// AES key (32 hex digits); overrides -s and the manifest
        #[arg(long)]
        key: Option<String>,
        /// Store text XML as-is instead of converting it back to binary XML
        #[arg(long)]
        keep_text_xml: bool,
        /// Ignore bnsdat.manifest.json and pack every file with default settings
        #[arg(long)]
        no_manifest: bool,
        /// Game data file whose aliases local tables refer to (when repacking local64.dat)
        #[arg(long)]
        aliases_from: Option<PathBuf>,
    },
    /// Rebuild a TADBOSLB table file (datafile64.bin, localfile64.bin) from edited table XML
    Rebuild {
        /// Folder of table XML, e.g. the datafile64 folder written by `extract -s`
        input: PathBuf,
        /// The original .bin that folder was decoded from (default: "<input>.bin")
        #[arg(long)]
        from: Option<PathBuf>,
        /// Unpacked client exe or schema JSON (the one the XML was decoded with)
        #[arg(short, long)]
        schema: PathBuf,
        /// Output .bin (default: "<input>.rebuilt.bin")
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Game data file whose aliases local tables refer to (when rebuilding localfile64.bin)
        #[arg(long)]
        aliases_from: Option<PathBuf>,
        /// Run every table through the writers even when unchanged (self-test)
        #[arg(long, hide = true)]
        force: bool,
    },
    /// Decode LMXBOSLB binary XML: a single file, or every file under a directory
    Xml {
        /// Input file or directory
        input: PathBuf,
        /// Output file or directory (default: "<input>.txt.xml" for a file, "<input>.decoded" for a directory)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Decode a TADBOSLB table file (datafile64.bin, localfile64.bin) to one XML per table
    Datafile {
        /// Input .bin file
        input: PathBuf,
        /// Unpacked client exe to read the table schema from (e.g. a BNSR dump), or a schema
        /// JSON saved by the `schema` command or --save-schema
        #[arg(short, long)]
        schema: PathBuf,
        /// Also write the schema in use to this JSON file
        #[arg(long)]
        save_schema: Option<PathBuf>,
        /// Output directory (default: "<input>.xml" next to the input)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Game data file to take aliases from when decoding local data (localfile64.bin)
        #[arg(long)]
        aliases_from: Option<PathBuf>,
        /// Only decode these tables (by name); repeatable
        #[arg(short, long)]
        table: Vec<String>,
        /// Emit zero/empty fields too
        #[arg(long)]
        all_fields: bool,
        /// List tables instead of decoding
        #[arg(short, long)]
        list: bool,
    },
    /// Read the table schema (Data::TableDefs) from an unpacked client exe and save it as JSON
    Schema {
        /// Unpacked client exe
        exe: PathBuf,
        /// Output JSON (default: "<exe>.schema.json")
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Extract { input, output, list, raw_xml, schema, aliases_from, all_fields, key } => {
            let schema = schema.map(|p| Schema::load(&p)).transpose()?;
            let (key, key_source) = resolve_key(key.as_deref(), schema.as_ref(), None)?;
            let tables = extract(&input, output, list, raw_xml, &key, &key_source)?;
            if tables.is_empty() {
                return Ok(());
            }
            let Some(mut schema) = schema else {
                eprintln!(
                    "found {} table file(s); pass -s <client exe or schema.json> to decode them",
                    tables.len()
                );
                return Ok(());
            };
            decode::prepare(&mut schema);
            for bin in &tables {
                // datafile64.bin -> datafile64\ next to it
                let out = bin.with_extension("");
                datafile_cmd(bin, &schema, Some(out), aliases_from.clone(), &[], all_fields, false)?;
            }
            Ok(())
        }
        Cmd::Repack { input, output, schema, key, keep_text_xml, no_manifest, aliases_from } => {
            let mut schema = schema.map(|p| Schema::load(&p)).transpose()?;
            if let Some(s) = schema.as_mut() {
                decode::prepare(s);
            }
            let opts = RepackOptions { key: key.as_deref(), keep_text_xml, no_manifest, aliases_from };
            repack(&input, &output, schema.as_ref(), &opts)
        }
        Cmd::Rebuild { input, from, schema, output, aliases_from, force } => {
            let mut schema = Schema::load(&schema)?;
            decode::prepare(&mut schema);
            let from = from.unwrap_or_else(|| input.with_extension("bin"));
            let original = fs::read(&from).with_context(|| format!("reading {}", from.display()))?;
            let game = aliases_from
                .map(|p| fs::read(&p).with_context(|| format!("reading {}", p.display())))
                .transpose()?;
            let game_df = game.as_deref().map(DataFile::parse).transpose()?;
            let (bytes, report) = rebuild::rebuild(&rebuild::RebuildInput {
                original: &original,
                xml_dir: &input,
                schema: &schema,
                game_data: game_df.as_ref(),
                force,
            })?;
            print_rebuild_report(&from, &report, bytes == original);
            let out = output.unwrap_or_else(|| with_suffix(&input, ".rebuilt.bin"));
            fs::write(&out, &bytes).with_context(|| format!("writing {}", out.display()))?;
            eprintln!("wrote {} ({} bytes)", out.display(), bytes.len());
            Ok(())
        }
        Cmd::Xml { input, output } => xml_cmd(&input, output),
        Cmd::Datafile { input, schema, save_schema, output, aliases_from, table, all_fields, list } => {
            let mut schema = Schema::load(&schema)?;
            if let Some(p) = &save_schema {
                save_schema_json(&schema, p)?;
            }
            decode::prepare(&mut schema);
            datafile_cmd(&input, &schema, output, aliases_from, &table, all_fields, list)
        }
        Cmd::Schema { exe, output } => {
            let schema = Schema::load(&exe)?;
            save_schema_json(&schema, &output.unwrap_or_else(|| with_suffix(&exe, ".schema.json")))
        }
    }
}

/// Picks the archive key: explicit hex, then the schema's (read from the client exe), then the
/// manifest's (what the directory was extracted with), then the built-in default.
fn resolve_key(
    explicit: Option<&str>,
    schema: Option<&Schema>,
    manifest: Option<&Manifest>,
) -> Result<([u8; 16], String)> {
    if let Some(hex) = explicit {
        return Ok((archive::parse_key(hex)?, "--key".into()));
    }
    if let Some(k) = schema.and_then(|s| s.pack_key.as_ref()) {
        let module = schema.map(|s| s.module.as_str()).unwrap_or("");
        return Ok((k.key_bytes()?, format!("{module} (PackEnc::Initialize @ {})", k.code)));
    }
    if schema.is_some() {
        eprintln!("warning: the schema has no pack key (old JSON or not found in the exe)");
    }
    if let Some(m) = manifest {
        return Ok((archive::parse_key(&m.key)?, format!("manifest ({})", m.key_source)));
    }
    Ok((archive::default_key(), "built-in default".into()))
}

/// Extracts an archive and writes its manifest. Returns the paths of extracted TADBOSLB
/// table files, if any.
fn extract(
    input: &Path,
    output: Option<PathBuf>,
    list: bool,
    raw_xml: bool,
    key: &[u8; 16],
    key_source: &str,
) -> Result<Vec<PathBuf>> {
    eprintln!("key {} from {key_source}", archive::key_hex(key));
    let mut ar = Archive::open(input, key)?;
    let h = &ar.header;
    eprintln!(
        "{}: version {}, {} files, table compressed={} encrypted={}, contents @ {:#x}",
        input.display(),
        h.version,
        ar.entries.len(),
        h.table_compressed,
        h.table_encrypted,
        ar.contents_offset
    );

    if list {
        for e in &ar.entries {
            println!(
                "{:>12} {:>12} {}{} {}",
                e.size,
                e.stored_size(),
                if e.compressed { 'Z' } else { '-' },
                if e.encrypted { 'E' } else { '-' },
                e.name
            );
        }
        return Ok(Vec::new());
    }

    let out_dir = output.unwrap_or_else(|| with_suffix(input, ".files"));
    let entries = ar.entries.clone();
    let (mut total, mut decoded) = (0u64, 0usize);
    let mut tables = Vec::new();
    let archive_name = input.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let h = &ar.header;
    let mut manifest = Manifest::new(
        archive_name,
        archive::key_hex(key),
        key_source.to_string(),
        h.table_compressed,
        h.table_encrypted,
        &h.padding,
    );
    for e in &entries {
        let dest = out_dir.join(safe_relative_path(&e.name)?);
        let mut data = ar.read(e)?;
        let mut kind = EntryKind::Raw;
        let mut xml_source = None;
        if bxml::is_binary_xml(&data) {
            kind = EntryKind::BinaryXml;
            if raw_xml {
                xml_source = Some(bxml::source_name(&data).with_context(|| format!("reading {}", e.name))?);
            } else {
                let doc = bxml::decode(&data).with_context(|| format!("decoding {}", e.name))?;
                xml_source = Some(doc.source);
                data = doc.xml.into_bytes();
                decoded += 1;
            }
        }
        if data.starts_with(datafile::MAGIC) {
            kind = EntryKind::Table;
            tables.push(dest.clone());
        }
        manifest.entries.push(ManifestEntry {
            name: e.name.clone(),
            kind,
            compressed: e.compressed,
            encrypted: e.encrypted,
            xml_source,
        });
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        fs::write(&dest, &data).with_context(|| format!("writing {}", dest.display()))?;
        total += data.len() as u64;
        println!("{}", e.name);
    }
    fs::create_dir_all(&out_dir)?;
    manifest.save(&out_dir)?;
    eprintln!(
        "extracted {} files ({} bytes, {decoded} binary XML decoded) to {}",
        entries.len(),
        total,
        out_dir.display()
    );
    Ok(tables)
}

/// Archive path (backslash separated) of a file relative to the pack root.
fn archive_name(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\\")
}

struct RepackOptions<'a> {
    key: Option<&'a str>,
    keep_text_xml: bool,
    no_manifest: bool,
    aliases_from: Option<PathBuf>,
}

fn print_rebuild_report(bin: &Path, r: &rebuild::Report, identical: bool) {
    if identical {
        eprintln!("{}: no table changes", bin.display());
    } else {
        eprintln!(
            "{}: rebuilt {} table(s) [{}]: {} records changed, {} added, {} removed, {} alias entries updated",
            bin.display(),
            r.tables_changed.len(),
            r.tables_changed.join(", "),
            r.records_changed,
            r.records_added,
            r.records_removed,
            r.aliases_changed
        );
    }
    if !r.missing_xml.is_empty() {
        eprintln!("  {} table XML files missing (kept as-is): {:?}", r.missing_xml.len(), &r.missing_xml[..r.missing_xml.len().min(5)]);
    }
}

/// Builds a .dat from a directory. With a manifest, entries keep their original flags and
/// binary XML is re-encoded; files not in the manifest are added compressed + encrypted
/// (.xml/.x16 as binary XML). Decoded table folders (`datafile64\` next to `datafile64.bin`)
/// are not packed as files: with a schema, the .bin is rebuilt from their XML; without one the
/// .bin is packed as-is.
fn repack(input: &Path, output: &Path, schema: Option<&Schema>, ro: &RepackOptions) -> Result<()> {
    let (key_arg, keep_text_xml, no_manifest) = (ro.key, ro.keep_text_xml, ro.no_manifest);
    let manifest = if no_manifest { None } else { Manifest::load(input)? };
    let (key, key_source) = resolve_key(key_arg, schema, manifest.as_ref())?;
    eprintln!("key {} from {key_source}", archive::key_hex(&key));
    if let Some(m) = &manifest {
        if m.key != archive::key_hex(&key) {
            eprintln!("note: packing with a different key than {} was extracted with", m.archive);
        }
    }
    let by_name: std::collections::HashMap<String, &ManifestEntry> = manifest
        .iter()
        .flat_map(|m| m.entries.iter())
        .map(|e| (e.name.to_lowercase(), e))
        .collect();

    // Collect files, skipping the manifest and decoded-table folders.
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let mut table_dirs: Vec<(PathBuf, PathBuf)> = Vec::new(); // (.bin, folder)
    let mut stack = vec![input.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))? {
            let path = entry?.path();
            let rel = path.strip_prefix(input).unwrap_or(&path).to_path_buf();
            if path.is_dir() {
                let bin = path.with_extension("bin");
                let is_table_dir = bin.is_file()
                    && fs::File::open(&bin)
                        .and_then(|mut f| {
                            let mut m = [0u8; 8];
                            std::io::Read::read_exact(&mut f, &mut m).map(|_| m)
                        })
                        .is_ok_and(|m| &m == datafile::MAGIC);
                if is_table_dir {
                    table_dirs.push((bin, path.clone()));
                } else {
                    stack.push(path);
                }
                continue;
            }
            if rel == Path::new(manifest::FILE_NAME) {
                continue;
            }
            files.push((archive_name(&rel), path));
        }
    }
    files.sort();

    // Rebuild table files from their decoded XML.
    let mut rebuilt: std::collections::HashMap<PathBuf, Vec<u8>> = Default::default();
    if !table_dirs.is_empty() {
        match schema {
            None => {
                for (bin, dir) in &table_dirs {
                    eprintln!(
                        "warning: {} not rebuilt from {} (pass -s to apply table edits); packing it as-is",
                        bin.display(),
                        dir.display()
                    );
                }
            }
            Some(schema) => {
                let game = ro
                    .aliases_from
                    .as_ref()
                    .map(|p| fs::read(p).with_context(|| format!("reading {}", p.display())))
                    .transpose()?;
                let game_df = game.as_deref().map(DataFile::parse).transpose()?;
                for (bin, dir) in &table_dirs {
                    let original = fs::read(bin).with_context(|| format!("reading {}", bin.display()))?;
                    let (bytes, report) = rebuild::rebuild(&rebuild::RebuildInput {
                        original: &original,
                        xml_dir: dir,
                        schema,
                        game_data: game_df.as_ref(),
                        force: false,
                    })
                    .with_context(|| format!("rebuilding {} from {}", bin.display(), dir.display()))?;
                    print_rebuild_report(bin, &report, bytes == original);
                    if bytes != original {
                        rebuilt.insert(bin.clone(), bytes);
                    }
                }
            }
        }
    }

    let prepared: Vec<Result<(NewEntry, bool, bool)>> = files
        .par_iter()
        .map(|(name, path)| {
            let mut data = match rebuilt.get(path) {
                Some(b) => b.clone(),
                None => fs::read(path).with_context(|| format!("reading {}", path.display()))?,
            };
            let known = by_name.get(&name.to_lowercase()).copied();
            let ext = Path::new(name).extension().map(|e| e.to_string_lossy().to_lowercase());
            let wants_binary = match known {
                Some(e) => e.kind == EntryKind::BinaryXml,
                None => matches!(ext.as_deref(), Some("xml" | "x16")),
            };
            let mut encoded = false;
            if wants_binary && !keep_text_xml && !bxml::is_binary_xml(&data) {
                let text = String::from_utf8(data).with_context(|| format!("{name}: not UTF-8 text XML"))?;
                let source = known.and_then(|e| e.xml_source.clone()).unwrap_or_else(|| name.clone());
                data = bxml::encode(&text, &source).with_context(|| format!("encoding {name} as binary XML"))?;
                encoded = true;
            }
            let entry = NewEntry {
                name: known.map(|e| e.name.clone()).unwrap_or_else(|| name.clone()),
                data,
                compressed: known.is_none_or(|e| e.compressed),
                encrypted: known.is_none_or(|e| e.encrypted),
            };
            Ok((entry, encoded, known.is_none()))
        })
        .collect();

    let (mut entries, mut encoded, mut added) = (Vec::new(), 0usize, Vec::new());
    for p in prepared {
        let (e, enc, new) = p?;
        encoded += enc as usize;
        if new {
            added.push(e.name.clone());
        }
        entries.push(e);
    }
    if let Some(m) = &manifest {
        let present: std::collections::HashSet<String> = entries.iter().map(|e| e.name.to_lowercase()).collect();
        let missing: Vec<&str> =
            m.entries.iter().filter(|e| !present.contains(&e.name.to_lowercase())).map(|e| e.name.as_str()).collect();
        if !missing.is_empty() {
            eprintln!("warning: {} manifest entries are missing and will not be packed: {:?}", missing.len(), &missing[..missing.len().min(10)]);
        }
    }
    if !added.is_empty() {
        eprintln!("adding {} files not in the manifest: {:?}", added.len(), &added[..added.len().min(10)]);
    }

    let opts = WriteOptions {
        key,
        table_compressed: manifest.as_ref().is_none_or(|m| m.table_compressed),
        table_encrypted: manifest.as_ref().is_none_or(|m| m.table_encrypted),
        padding: manifest.as_ref().and_then(|m| m.padding_bytes()),
    };
    let count = entries.len();
    let size = archive::write_archive(output, entries, &opts)?;
    eprintln!(
        "packed {count} files ({encoded} text XML re-encoded to binary) into {} ({size} bytes)",
        output.display()
    );
    Ok(())
}

/// Decodes one binary XML file, or every binary XML file under a directory (others are skipped).
fn xml_cmd(input: &Path, output: Option<PathBuf>) -> Result<()> {
    if input.is_file() {
        let data = fs::read(input).with_context(|| format!("reading {}", input.display()))?;
        let doc = bxml::decode(&data).with_context(|| format!("decoding {}", input.display()))?;
        let out = output.unwrap_or_else(|| with_suffix(input, ".txt.xml"));
        fs::write(&out, doc.xml).with_context(|| format!("writing {}", out.display()))?;
        eprintln!("{} -> {} (source: {})", input.display(), out.display(), doc.source);
        return Ok(());
    }
    let out_root = output.unwrap_or_else(|| with_suffix(input, ".decoded"));
    let (mut ok, mut skipped, mut failed) = (0usize, 0usize, 0usize);
    let mut stack = vec![input.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))? {
            let path = entry?.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let data = fs::read(&path)?;
            if !bxml::is_binary_xml(&data) {
                skipped += 1;
                continue;
            }
            let rel = path.strip_prefix(input).unwrap_or(&path);
            let out = out_root.join(rel);
            match bxml::decode(&data) {
                Ok(doc) => {
                    if let Some(parent) = out.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::write(&out, doc.xml).with_context(|| format!("writing {}", out.display()))?;
                    ok += 1;
                }
                Err(e) => {
                    eprintln!("{}: {e:#}", path.display());
                    failed += 1;
                }
            }
        }
    }
    eprintln!("decoded {ok}, failed {failed}, skipped {skipped} non-binary files -> {}", out_root.display());
    if failed > 0 {
        bail!("{failed} files failed to decode");
    }
    Ok(())
}

fn save_schema_json(schema: &Schema, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut w = BufWriter::new(
        fs::File::create(path).with_context(|| format!("creating {}", path.display()))?,
    );
    serde_json::to_writer_pretty(&mut w, schema)?;
    w.flush()?;
    eprintln!("wrote schema ({} tables) to {}", schema.tables.len(), path.display());
    Ok(())
}

fn datafile_cmd(
    input: &Path,
    schema: &Schema,
    output: Option<PathBuf>,
    aliases_from: Option<PathBuf>,
    only: &[String],
    all_fields: bool,
    list: bool,
) -> Result<()> {
    let data = fs::read(input).with_context(|| format!("reading {}", input.display()))?;
    let df = DataFile::parse(&data)?;
    let h = &df.header;
    let gv = h.game_version;
    eprintln!(
        "{}: version {}, game {}.{}.{}.{}, {} tables, {} aliases{}",
        input.display(),
        h.version,
        gv[0],
        gv[1],
        gv[2],
        gv[3],
        df.tables.len(),
        h.alias_count,
        if df.aliases.is_none() { " (local data: no alias map)" } else { "" }
    );

    let by_type = schema.by_type();

    if list {
        for t in &df.tables {
            let def = by_type.get(&t.ty);
            let name = def.map(|d| d.name.as_str()).unwrap_or("?");
            let ver_ok = def.is_some_and(|d| d.major == t.major && d.minor == t.minor);
            println!(
                "{:>4} {:<40} v{}.{}{} kind={} cached={} {:>11} bytes",
                t.ty,
                name,
                t.major,
                t.minor,
                if ver_ok { "" } else { " (schema mismatch)" },
                t.kind,
                t.body.first().copied().unwrap_or(0),
                t.body.len()
            );
        }
        return Ok(());
    }

    // Local data references game-data records; borrow that file's alias map if given.
    let alias_src;
    let external;
    let aliases: &[(String, u64)] = match (&df.aliases, aliases_from) {
        (Some(a), _) => a,
        (None, Some(p)) => {
            alias_src = fs::read(&p).with_context(|| format!("reading {}", p.display()))?;
            external = DataFile::parse(&alias_src)?.aliases.unwrap_or_default();
            &external
        }
        (None, None) => &[],
    };

    let out_dir = output.unwrap_or_else(|| with_suffix(input, ".xml"));
    fs::create_dir_all(&out_dir).with_context(|| format!("creating {}", out_dir.display()))?;
    let write_aliases = || -> Result<()> {
        if df.aliases.is_some() && only.is_empty() {
            let mut w = BufWriter::new(fs::File::create(out_dir.join("_aliases.tsv"))?);
            for (a, k) in aliases {
                writeln!(w, "{a}\t{k}")?;
            }
            w.flush()?;
        }
        Ok(())
    };

    let ctx = decode::Ctx {
        tables_by_type: by_type.clone(),
        aliases: datafile::alias_index(
            aliases,
            &schema.tables.iter().map(|t| (t.name.as_str(), t.ty)).collect(),
        ),
        all_fields,
        icon_table: schema.tables.iter().find(|t| t.name == "icontexture").map(|t| t.ty),
    };

    enum Outcome {
        Decoded(String, u64),
        Raw(String),
        Skipped,
    }
    let decode_one = |t: &datafile::TableBlob| -> Result<Outcome> {
        let Some(def) = by_type.get(&t.ty) else {
            fs::write(out_dir.join(format!("_type{}.raw", t.ty)), t.body)?;
            return Ok(Outcome::Raw(format!("table type {}: not in schema, dumped raw", t.ty)));
        };
        if !only.is_empty() && !only.iter().any(|n| n == &def.name) {
            return Ok(Outcome::Skipped);
        }
        if def.major != t.major || def.minor != t.minor {
            fs::write(out_dir.join(format!("{}.raw", def.name)), t.body)?;
            return Ok(Outcome::Raw(format!(
                "{}: file v{}.{} != schema v{}.{}, dumped raw (use the matching client exe)",
                def.name, t.major, t.minor, def.major, def.minor
            )));
        }
        let path = out_dir.join(format!("{}.xml", def.name));
        let mut w = BufWriter::with_capacity(1 << 20, fs::File::create(&path)?);
        let n = decode::write_table(&ctx, def, t, &mut w)
            .with_context(|| format!("decoding table {}", def.name))?;
        w.flush()?;
        Ok(Outcome::Decoded(def.name.clone(), n))
    };

    // Tables are independent: decode them in parallel, biggest first so the long ones start
    // early, then report in file order.
    let mut order: Vec<usize> = (0..df.tables.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(df.tables[i].body.len()));
    let (alias_result, mut results) = rayon::join(write_aliases, || {
        order.par_iter().map(|&i| (i, decode_one(&df.tables[i]))).collect::<Vec<_>>()
    });
    alias_result.context("writing _aliases.tsv")?;
    results.sort_by_key(|(i, _)| *i);

    let (mut ok, mut raw) = (0usize, 0usize);
    for (_, r) in results {
        match r? {
            Outcome::Decoded(name, n) => {
                println!("{name:<40} {n:>8} records");
                ok += 1;
            }
            Outcome::Raw(msg) => {
                eprintln!("{msg}");
                raw += 1;
            }
            Outcome::Skipped => {}
        }
    }
    eprintln!("decoded {ok} tables, {raw} raw, to {}", out_dir.display());
    Ok(())
}

fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.to_path_buf().into_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

/// Archive names use backslashes; refuse anything that would escape the output directory.
fn safe_relative_path(name: &str) -> Result<PathBuf> {
    let normalized = name.replace('\\', "/");
    let p = Path::new(&normalized);
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(s) => out.push(s),
            Component::CurDir => {}
            _ => bail!("refusing unsafe entry path {name:?}"),
        }
    }
    if out.as_os_str().is_empty() {
        bail!("empty entry path");
    }
    Ok(out)
}
