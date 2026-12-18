# memdump

Live Windows process memory dumper that rebuilds a **mapped-layout PE** with
reconstructed headers, sections and imports — so IDA, Ghidra and Binary Ninja
load the dump without `The imports segment seems to be destroyed...`.

Rust, zero external crates, raw Win32 via `unsafe extern "system"` in
`src/sys.rs`. Built the same way as `../HookloaderRS` (`build.ps1`, manual
error type, no `unwrap()` in production paths).

## Why IDA complains about raw dumps

A normal Windows dump is memory bytes, not a file image:

- Section raw pointers/sizes still describe the **on-disk** file, not memory
  (`FileAlignment` 0x200 vs `SectionAlignment` 0x1000).
- Headers are often partially wiped by protectors/loaders.
- The import directory descriptors and IAT entries are patched at load time;
  after IAT binding the hint/name RVAs are gone, or the directory RVA points at
  unmapped/overwritten data.
- Packers add sections at runtime that never existed in the file header.

`memdump` fixes those at dump time instead of post-processing with Scylla.

## Design

1. **Read the live image** (`image.rs`) page-by-page with `VirtualQueryEx` +
   `ReadProcessMemory`. Guard/no-access pages are skipped and stay zero so the
   target is never faulted. Hard cap: 1 GiB.
2. **Headers** (`lib.rs`, `image.rs`): `--template` wins when given; otherwise
   valid in-memory headers are used; otherwise headers are read from the
   on-disk module path; otherwise the dump fails asking for `--template`.
   A template header is copied through the section table and patched for the
   live module size if needed.
3. **Sections** (`rebuild.rs`): every section gets
   `PointerToRawData == VirtualAddress` (memory layout, RVA == file offset),
   `FileAlignment` set to `min(SectionAlignment, 0x1000)` for original
   sections, derived sections aligned to 0x1000. Section headers are patched
   in place; one header slot is reserved for the appended import section.
   `--auto-sections` derives sections from live page protections instead of
   trusting the header table. Characteristics come from live page protections
   (code/read/write) unless `--keep-characteristics` is set.
4. **Imports** (`imports.rs`), in cascade order:
   - memory Import Directory descriptors (original INT hint/name thunks, or
     IAT pointer resolution through the target's loaded export tables);
   - data-section descriptor-chain scan (`--scan-imports`, default on);
   - IAT autosearch (`--iat-scan`, and always as a last resort when no
     descriptors were found).
   - Each module's IAT is patched in place when the zero-terminated slot count
     matches the rebuilt INT and nothing overlaps; otherwise a fresh IAT is
     written in `.rimport`. Unresolved pointers become `unknown_<hex>`
     hint/name entries in `.rimport`.
5. **Append `.rimport`**: descriptors, DLL name strings, hint/name table, INTs
   and new IAT arrays, with Import and IAT data directories updated and
   `SizeOfImage` rounded up to `SectionAlignment`. `CheckSum` is zeroed.
6. **Verify** (`verify.rs`): the dumper runs the same structural check exposed
   by `--verify` before reporting success.

The result is for **analysis**, not execution. It is mapped-layout, not a
snapshotted runnable binary; imports that were dynamically resolved or
obfuscated by a protector stay as `unknown_<hex>` names until you rename
them.

## Build

```powershell
.\build.ps1
```

Calls `cargo.exe build --release`, then copies `target\release\memdump.exe` to
`..\build\memdump.exe`. Plain cargo works too:

```powershell
cargo build --release
```

## Usage

```
memdump --pid <pid> [options]
memdump --name <process.exe> [options]
memdump --list
memdump --verify <file>

TARGET:
  --pid <n>                 Process ID to dump
  --name <name>             Process name (case-insensitive, .exe optional)
  --module <name|path>      Module to dump (default: main executable)

OUTPUT:
  --out <path>              Default: <module>_<pid>_dump.exe
  --force                   Overwrite an existing output file
  --oep <rva|va>            Override AddressOfEntryPoint (0x hex, decimal, bare hex)
  --template <file>         Use headers from this on-disk PE

REBUILD:
  --scan-imports            Scan data sections for descriptor chains (default: on)
  --no-scan-imports         Disable that scan
  --iat-scan                Force IAT autosearch even if descriptors were found
  --auto-sections           Derive sections from page protections
  --no-imports              Skip import reconstruction
  --keep-characteristics    Keep header characteristics instead of deriving them
  --verbose, -v             Print rebuild notes

UTILITY:
  --list                    List running processes
  --verify <file>           Verify mapped layout, sections and imports
  -h, --help / -V, --version
```

Exit codes: `0` success/clean verify, `1` runtime error or verify issues,
`2` usage error.

Examples:

```powershell
memdump --name game.exe --out game_dump.exe --verbose
memdump --pid 4242 --module GameAssembly.dll --template GameAssembly.dll --out ga_dump.dll
memdump --pid 4242 --oep 0x27F120 --force
memdump --verify game_dump.exe
```

Run elevated for other users' or protected processes. Use
`--template <clean on-disk exe>` when the in-memory header is wiped; if that
exe is packed, pass an unpacked copy matching the memory image.

## Verification

On a live 64-bit `ping.exe` and 32-bit SysWOW64 `ping.exe`, the tool reports
`verify: clean`, reconstructs 70 imports / 19 modules (PE32+) and 68 imports /
18 modules (PE32), and `llvm-readobj --coff-imports` parses the resulting
`.rimport` table with matching module counts.

## Layout

| File | Role |
| --- | --- |
| `src/sys.rs` | Raw Win32 FFI, `OwnedHandle`, Toolhelp process/module lists |
| `src/pe.rs` | PE header/section/data-directory parsing + header writers |
| `src/image.rs` | Header probe, template load, page-aware image read |
| `src/rebuild.rs` | Mapped-layout section rebuild |
| `src/imports.rs` | Descriptor/scan/export resolution and `.rimport` writer |
| `src/verify.rs` | Structural verifier used by dump and `--verify` |
| `src/lib.rs` | `DumpOptions`, `dump_process`, output helpers |
| `src/main.rs` | CLI |
| `src/errors.rs` | `DumpError` -> `Display` |
| `tests/integration.rs` | Live child-process dump/template tests, helper tests |

## Tests and checks

```powershell
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

## Limitations

- Not a runnable reconstruction: mapped layout, no relocation/rebuild of
  runtime-resolved imports. For execution use a loader.
- Protector-wrapped or dynamically resolved imports become `unknown_<hex>`
  hint/name entries; the address is preserved for manual annotation.
- Guard/no-access/unreadable pages are zero-filled and counted in the report.
- Images over 1 GiB are refused.
- Wiped headers without a matching `--template` fail closed.
- IAT autosearch is heuristic; `--verbose` prints which strategy was used.

## Research references

- [glmcdona/Process-Dump](https://github.com/glmcdona/Process-Dump) — mapped
  dump + import rebuild workflow.
- [NtQuery/Scylla](https://github.com/NtQuery/Scylla) — IAT autosearch and
  import reconstruction reference.
- [hasherezade/pe-sieve](https://github.com/hasherezade/pe-sieve) — `imp`
  dump/rebuild modes and section recovery.
- [OALabs/PyIATRebuild](https://github.com/OALabs/PyIATRebuild) — IAT rebuild
  heuristics.
- [000nico/process-dumper](https://github.com/000nico/process-dumper) —
  memory-to-PE dump approach.
- crates [pe-scylla](https://crates.io/crates/pe-scylla) and
  [pe-edit](https://crates.io/crates/pe-edit) — prior art for PE import-table
  editing in Rust.
