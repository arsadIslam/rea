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

## Case study: the `missav.ws` string

An initial strings pass flagged `https://missav.ws` (an adult video-streaming
site) among the URL constants — unexpected in a nominally official binary, so it
was worth tracing to ground.

**Static trace result (benign).** The string occurs exactly once (`0x00743268`),
with a single cross-reference, inside `FUN_005a0870` — the download-worker/init
routine. The use is a case-insensitive prefix match on the URL being
downloaded:

```c
// param_1[3] is the per-download state struct; +0x124 is its URL field
if (__strnicmp(url, "https://missav.ws", 0x11) == 0)   // 0x11 == strlen
    *(uint32_t *)(param_1[3] + 0x188) = 5;              // set an internal download-mode field
```

It sits in a run of **per-site download handlers** that all special-case the
current download URL the same way:

| Host matched | Action on match |
|--------------|-----------------|
| `emusic.com` | calls helper `FUN_005d9700` |
| `docplayer.` | sets flag `+0x37a = 1` |
| **`missav.ws`** | sets `+0x188 = 5` |
| `owocdn.top` | sets `+0x188 = 5`, `+0x180 = 1`, `+0x184 = 1` |
| `.googlevideo.com` / `.drive.google.com` | parses/rewrites `videoplayback?…&ip=` URLs |

**Assessment.** This is idiomatic IDM per-site video-download tuning, not a
redirect, hijack, or exfiltration path. It only fires when the user is *already*
downloading from that host, and merely sets an internal mode value (`0x188 = 5`
— identical to the treatment of `owocdn.top`, another video CDN). No user data
is sent anywhere and no unrelated download is rewritten.

**Provenance (unresolved).** Static analysis can't prove whether this specific
site entry ships in Tonec's official `6.43.20` build or was added by a
third-party repacker. The presence of adult-CDN entries (`missav.ws`,
`owocdn.top`) plus a stray, manifest-unreferenced `idmcchandler2_64.dll`
(dated 2015) found beside the extracted tree is weak evidence of a repack — but
the *behavior* is harmless either way. Confirming provenance would require a
byte-diff of `.text` / `.rdata` against a known-good official `IDMan.exe` of the
same build.

## Reproducing

```bash
python3 tools/idm_installer_unpack.py idman643build20.exe ./idm-extracted
export RE_OUT="$PWD/re-analysis"
"$GHIDRA/support/analyzeHeadless" ./ghidra-project IDM \
  -import ./idm-extracted/IDMan.exe -scriptPath ./tools -postScript REInfo.java
```
