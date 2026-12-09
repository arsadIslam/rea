# IDM installer overlay format

Reverse-engineered from `idman643build20.exe` (IDM 6.43 build 20). Other builds
observed to use the same layout.

## Container

The file is a normal **PE32 (x86) GUI executable** — a small stub whose version
info identifies it as `installer.exe` / "Internet Download Manager installer".
The real payload lives in the **overlay**: the bytes after the last PE section's
raw data.

```
+-------------------+  0x00000000
| PE headers        |
| .text/.rdata/...  |   (stub installer.exe, ~95 KB)
+-------------------+  overlay_start  (= max(section.PointerToRawData + SizeOfRawData))
| record 0 (manifest)|
| record 1           |
| ...                |
| record N           |
+-------------------+
| PE SECURITY dir    |   Authenticode signature (trailing, not part of the records)
+-------------------+  EOF
```

`overlay_start` is computed from the section table, not hard-coded. For build 20
it is `0x17400`.

## Record layout

Each record is a 32-byte header followed by a raw zlib stream. All integers are
little-endian.

| Offset | Size | Field |
|-------:|-----:|-------|
| 0  | 4  | uncompressed size |
| 4  | 4  | compressed size |
| 8  | 8  | FILETIME — creation |
| 16 | 8  | FILETIME — last access |
| 24 | 8  | FILETIME — last write |
| 32 | *compressed size* | zlib stream (RFC 1950; seen with CMF/FLG `78 da`) |

`FILETIME` is the standard Win32 100-ns-ticks-since-1601 value. The zlib stream
is self-terminating, so a parser can also rely on `decompressobj().unused_data`
to find the next record and treat the compressed-size field as a cross-check.

### Record 0 — manifest

A plain-text script (not a file written to disk as-is) describing the install.
Relevant tokens:

```
<DEST>
  <LNK5=PROG,N="Internet Download Manager"<P5="IDMan.exe"><RUN>
  <LNK11=NULL<P11="Languages\idm_fa.lng">
  ...
<REGISTRY>
  <DEL<R1="HKLM\...\Uninstall\Internet Download Manager"> ...
</REGISTRY>
</DEST>
```

- `<Pn="name">` gives the payload file name for slot *n* (1-based). Names may
  contain `\` subdirectory separators.
- `<LNKn=...>` describes Start-menu shortcuts; `<RUN>`/`<SETUP>` mark launch and
  setup actions; the `<REGISTRY>` block lists uninstall registry entries.

### Records 1..N — payload files

Each subsequent record is the decompressed bytes of one file, in the same order
as the `Pn` entries in the manifest. For build 20 there are 187 payload files.

## Notes for implementers

- The trailing Authenticode signature (PE `SECURITY` data directory) sits after
  the last record; stop iterating when the bytes at `pos+32` are not a zlib
  header.
- Preserve the three FILETIMEs if you want to restore original timestamps.
- Recreate `\`-separated subdirectories (e.g. `Languages/`, `Toolbar/`).
