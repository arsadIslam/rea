# rea — IDM installer format & reverse-engineering notes

Research tooling and notes for understanding the **Internet Download Manager
(IDM)** installer format and the structure of its main binary. The purpose is
interoperability and education: documenting an undocumented self-extractor
format and the high-level architecture of the application.

> **No copyrighted binaries are included.** IDM / `IDMan.exe` and all bundled
> files are commercial software © Tonec Inc. This repo contains only original
> tooling and derived *notes*. To use the unpacker you must supply an installer
> you legitimately possess. See [LICENSE / legal note](#legal-note).

## Contents

| Path | What it is |
|------|------------|
| `tools/idm_installer_unpack.py` | Pure-Python unpacker for the `idman*.exe` overlay format |
| `tools/REInfo.java` | Ghidra headless script that dumps summary / imports / functions / strings / decompiled entry points |
| `docs/installer-format.md` | Byte-level spec of the installer overlay format |
| `docs/findings.md` | High-level analysis of `IDMan.exe` (architecture, toolchain, API surface) |

## The installer format (summary)

`idman*.exe` is a small 32-bit stub PE (`installer.exe`) with a large **overlay**
appended after the PE sections. The overlay is a flat sequence of
zlib-compressed records:

```
[uint32 uncompressedSize][uint32 compressedSize][3 x FILETIME (8 bytes)][zlib stream]
```

- Record **0** is a plain-text **manifest** listing every payload file
  (`<P5="IDMan.exe">`, `<P11="Languages\idm_fa.lng">`, ...).
- Records **1..N** are the payload files, in manifest order. File names may
  contain `\` path separators.

Full details in [`docs/installer-format.md`](docs/installer-format.md).

## Usage

```bash
# List the payload file names without extracting
python3 tools/idm_installer_unpack.py idman643build20.exe --list

# Extract everything (preserves Languages/ and Toolbar/ subfolders + mtimes)
python3 tools/idm_installer_unpack.py idman643build20.exe ./idm-extracted
```

Static analysis with Ghidra (headless):

```bash
export RE_OUT="$PWD/re-analysis"
"$GHIDRA/support/analyzeHeadless" ./ghidra-project IDM \
  -import ./idm-extracted/IDMan.exe \
  -scriptPath ./tools -postScript REInfo.java
```

## Legal note

This project is for **interoperability and security research**. It neither
includes nor distributes any IDM/Tonec code or assets, and it is not a crack,
keygen, loader, or license bypass — nothing here defeats trial, registration,
or activation. Reverse engineering may be restricted by the IDM EULA and by law
in your jurisdiction; you are responsible for ensuring your use is lawful.
