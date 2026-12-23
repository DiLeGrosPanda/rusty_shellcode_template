# What-is-this
no_std Rust shellcode template.
Took a decent amont of work and tests.
Msvc and gnu toolchains both work with little fix.

# Usage
```powershell
cargo build --release
.\target\release\template.exe
python.exe .\extract_text_section.py .\target\release\template.exe payload.bin
#objcopy.exe -j .text -O binary .\target\release\template.exe payload.bin
.\DynWin32-ShellcodeLocalThread.ps1
```

# no_std constraints
Violating these causes silent crashes that are hard to debug.

## Strings
Never use `static`/`const` byte strings — they land in `.rdata` which is stripped.
Wrap in `obf_str!()` at the call site. For wide strings (W-suffix Win32 APIs), use `obf_wstr!()`.

## Statics
Every `static` must have `#[unsafe(link_section = ".text")]`, including numeric flags passed by pointer to Win32.
Declare them inside the function body, not at module scope.
This includes lookup tables — e.g. `B64_TABLE` needs `.text` placement or it silently reads zeroes.

## Jump Tables
The compiler may generate jump tables that reference data outside `.text`.
Use `core::ptr::read_volatile` on flag comparisons to prevent the optimizer from generating them.

## Win32 API Resolution
No `extern "system"` blocks. All Win32 functions are resolved at runtime:
1. Define a hash constant: `const FOO_HASH: u32 = jenkins_hash_str(b"FuncName");`
2. Resolve via PEB: `get_func_by_hash(module_base, FOO_HASH)`
3. Cast with `transmute` to the correct function pointer type
It DOES handle forwarded exports

## No `format!` / `core::fmt`
Pulling in `core::fmt` generates `.rdata` references. Use helpers like `write_u32_decimal`
to convert integers to ASCII on the stack.

