# IDMan.exe — high-level analysis

Target: `IDMan.exe` extracted from `idman643build20.exe` (IDM 6.43 build 20).
Analysis via Ghidra 12.2 headless auto-analysis. These are derived, high-level
notes — no decompiler output or copyrighted content is reproduced here.

## Binary identity

| Property | Value |
|----------|-------|
| Format | PE32, x86 (32-bit) |
| Image base | `0x00400000` |
| Entry point | `0x006b107c` → `__security_init_cookie` → `__tmainCRTStartup` (MSVC CRT) |
| Toolchain | Microsoft Visual C++ (Ghidra matched **Visual Studio 2008** library signatures) |
| Framework | **MFC** (message maps, `CDHtmlEventSink`, DHTML event plumbing) |
| Packing | None — section entropy is normal (`.text` ≈ 6.6), analysis is reliable |
| Functions | ~22,500 recovered (~12,900 auto-named from library signatures) |
| Defined strings | ~7,400 |

### Memory map

```
.text   0x00401000  r-x   code
.rdata  0x00707000  r--   const data / imports
.data   0x007f8000  rw-   mutable data
.rsrc   0x0080d000  r--   resources (dialogs, bitmaps, version)
.reloc  0x00a3b000  r--   base relocations
```

## API surface (imports)

634 imported symbols across 14 system DLLs. By capability:

- **Networking:** `WININET` (`InternetCrackUrl`, `InternetCombineUrl`,
  `InternetCanonicalizeUrl`, `InternetGet/SetCookie`) + `WS2_32` sockets — the
  download engine.
- **Browser integration:** `OLE32` / `OLEAUT32` / `OLEACC` with an MFC DHTML
  event sink; registry wiring for Internet Explorer (BHO, `MenuExt`), Mozilla/
  Firefox/SeaMonkey/Netscape extensions, Chrome, Opera, and native-messaging
  hosts (`com.tonec.idm`, `Tonec.IDM.IDMan`).
- **System/UI:** `KERNEL32`, `USER32`, `GDI32`, `COMCTL32`, `COMDLG32`,
  `SHELL32`, `SHLWAPI`.
- **Registry:** `ADVAPI32` (`RegCreateKeyExW`, `RegQueryValueExW`,
  `RegSetValueExW`, ...). Primary config roots:
  `SOFTWARE\Internet Download Manager` and `Software\DownloadManager\IDMBI`.

## Behavioral surface (from strings/imports)

- Talks to Tonec endpoints under `*.internetdownloadmanager.com`, including a
  licensing/registration flow (`secure.internetdownloadmanager.com` —
  `buy.html`, `get_prices_for_app.html`, `subscription.html`,
  `blocked_serial_info.html`). i.e. serial validation / trial enforcement is
  server-assisted.
- Browser-extension assets and update URLs (e.g. Chrome CRX update service).

## Integrity flag ⚠️

Among the URL strings in this particular build is **`https://missav.ws`** (an
adult site) sitting alongside the legitimate Tonec domains — not something
expected in a pristine official `IDMan.exe`. Combined with a stray
`idmcchandler2_64.dll` (dated 2015, not referenced by this build's manifest)
found next to the extracted tree, this suggests the installer may be a
**repackaged / modified build** rather than a clean download from
internetdownloadmanager.com. Provenance should be verified before trusting it.

## Reproducing

```bash
python3 tools/idm_installer_unpack.py idman643build20.exe ./idm-extracted
export RE_OUT="$PWD/re-analysis"
"$GHIDRA/support/analyzeHeadless" ./ghidra-project IDM \
  -import ./idm-extracted/IDMan.exe -scriptPath ./tools -postScript REInfo.java
```
