# Third-party header notices

The archive bridge vendors public API headers used by the iOS build:

- `lzma.h` and `lzma/`: XZ Utils / liblzma public headers. The upstream header states that the library is in the public domain; retain its header notices.
- `libzstd.h`: Zstandard public API header. Copyright and license notices are retained in the header; consult the upstream BSD license for redistribution terms.
- `bzlib.h`: bzip2 public API header, version 1.0.8. Its copyright/license notice is retained in the header.
- `liblzma.5.tbd` and `libzstd.1.tbd`: linker interface stubs provided as linker interface stubs for the iOS build. They are not runtime libraries.

Runtime implementations are linked from the target platform or jailbreak runtime; no third-party compression runtime binaries are bundled here.
