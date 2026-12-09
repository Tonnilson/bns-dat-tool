# bns-dat-tool

Reads and repacks Blade & Soul (BNSR / UE4) client data:

| Layer | Magic | Files | Commands |
|---|---|---|---|
| Pack archive | `UOSEDALB` | `xml64.dat`, `config64.dat`, `local64.dat` | `extract`, `repack` |
| Binary XML | `LMXBOSLB` | `*.xml`, `*.x16` (inside the archives) | `extract`/`repack` (automatic), `xml` |
| Table data | `TADBOSLB` | `datafile64.bin`, `localfile64.bin` (inside the archives) | `datafile`, `rebuild`, `repack` (automatic) |

Works with the NAEU LIVE (0.5.x) and NEO (0.8.x) clients.

## Usage

```powershell
# Unpack an archive, decode its binary XML, and (with -s) decode any table file inside it
# into "<name>\" (out\xml64\datafile64\, out\local64\localfile64\)
bns-dat-tool-cli extract "F:\NCSOFT\BnS_UE4\BNSR\Content\local\NCWest\data\xml64.dat" -s "G:\BNS Dumps\NA\NEW\BNSR_0.5.10702.1.exe" -o out\xml64
bns-dat-tool-cli extract "F:\NCSOFT\BnS_UE4\BNSR\Content\local\NCWest\English\data\local64.dat" -s "G:\BNS Dumps\NA\NEW\BNSR_0.5.10702.1.exe" `
    --aliases-from out\xml64\datafile64.bin -o out\local64

# Edit files in out\xml64, then pack the folder back into a .dat
bns-dat-tool-cli repack out\xml64 -o xml64.dat -s "G:\BNS Dumps\NA\NEW\BNSR_0.5.10702.1.exe"
```

Other commands:

```powershell
# Decode the game tables on their own (one XML per table, plus _aliases.tsv)
bns-dat-tool-cli datafile out\xml64\datafile64.bin -s "G:\BNS Dumps\NA\NEW\BNSR_0.5.10702.1.exe" -o out\tables

# Rebuild a table file from edited table XML (without repacking the archive)
bns-dat-tool-cli rebuild out\xml64\datafile64 -s "G:\BNS Dumps\NA\NEW\BNSR_0.5.10702.1.exe" -o datafile64.bin

# Decode binary XML that was extracted with --raw-xml (a file or a whole directory)
bns-dat-tool-cli xml out\xml64 -o out\xml64-text

# Save the schema (table definitions + archive key) from an exe as JSON
bns-dat-tool-cli schema "G:\BNS Dumps\NA\NEW\BNSR_0.5.10702.1.exe" -o schema\BNSR_0.5.10702.1.json
```

Useful flags: `-l` lists entries/tables, `-t <name>` decodes selected tables, `--all-fields`
also writes fields that are at their default value, `--raw-xml` keeps binary XML as-is.

## Repacking

`extract` writes `bnsdat.manifest.json` into the output folder: each entry's flags and form
(binary XML or raw), the header padding, and the key used. `repack` uses it so a rebuilt archive
matches the original:

- Text XML is converted back to binary XML (`--keep-text-xml` stores it as text instead).
  Decoded XML marks the source's dropped comments with empty `<!---->` placeholders; keep them
  so node structure and line numbers are reproduced. An unmodified round trip is byte-identical
  for over 99% of binary XML files; the rest differ only in one text node's line number.
- Files added to the folder are packed too (compressed + encrypted; `.xml`/`.x16` as binary XML);
  files deleted from it are dropped with a warning.
- Decoded table folders (`datafile64\` next to `datafile64.bin`) are not packed as files. With
  `-s`, any table XML in them that was edited is rebuilt into the `.bin` first (see below);
  without `-s` the `.bin` is packed as it is.
- `--no-manifest` packs every file with default settings.

## Rebuilding table files

`rebuild` (and `repack -s`) decodes every table of the original `.bin`, compares it with the XML
in the folder, and re-encodes only the tables that differ. Unchanged tables, records and
compressed chunks keep their original bytes, so a rebuild with no edits is byte-identical.

- Edit values, add records, or remove records (multi-key tables only). Fields left out of a new
  record get their schema default. References can use aliases, including aliases of records
  added in the same rebuild; the alias map is updated for added, renamed and removed records.
- Auto-key tables (keys are record positions, e.g. `npc`, `item`): records can be edited or
  appended, not removed, since that would shift every later key.
- NEO publisher overrides (records after the `publisher-specific override records` comment) can
  be edited; in multi-key tables they can also be added or removed.
- Every re-encoded record is decoded again and checked against the XML before writing.
- `localfile64` has no alias map of its own: pass `--aliases-from <datafile64.bin>` as when
  extracting. `--from <file.bin>` selects the original if it is not next to the folder.
- Removing a record does not fix references to it in other tables.
- Set the environment variable `BNS_TIMING=1` to print how long each phase takes.

## Key and schema

The `.dat` archives are AES-128-ECB encrypted. The client derives the key in
`PackEnc::Initialize` (`key[i] = bytes[i & 3] ^ (dwords[i & 3] >> (i % 24))`). With `-s <exe>`
the tool finds that code in the exe, reads the constants and uses the key it derives. The schema
JSON stores it as `pack_key`. Key priority: `--key <hex>`, then `-s` (exe or schema JSON), then
the folder's manifest (for `repack`), then a built-in default. That default is the key every client
so far has used.

`TADBOSLB` records are raw in-memory structs, so decoding needs the table definitions
(`Data::TableDefs`) compiled into the client. `-s` reads them from the exe as well
(`src/exe.rs`). No symbols are needed: the array is found through the `abnormalcamera` table name.
The shipped `BNSR.exe` is packed, so use an unpacked dump. After a client patch, point `-s` at
the new dump. Tables whose version differs from the schema are written as `<name>.raw`.
