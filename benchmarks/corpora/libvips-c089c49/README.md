# libvips vipsload dimension overflow and blob-copy control

This development case pins the public libvips source immediately before
[fix `61e71c1`](https://github.com/libvips/libvips/commit/61e71c13328ed72d0a530dffc19b9b225072bdf9):
`c089c49905f4b651e558c6e3df65c27d8943de7b`. The maintainer's
[GHSA-2fcj-gj27-279x](https://github.com/libvips/libvips/security/advisories/GHSA-2fcj-gj27-279x)
identifies CVE-2026-33327, the `vipsload` dimension overflow, as fixed in
8.18.1. This case is source-reviewed and publicly labeled; no exploit was
run for the corpus addition.

At this pin, `vips_image_sanity` checks positive dimensions but does not
check that element size × bands × width × height fits the `guint64`
pixel-size calculation. The positive label is anchored at the missing
checked-product guard near `libvips/iofuncs/image.c:680`. The fix adds
that guard, calls sanity during object build, and adjusts write
preparation. `vipsload` opens native files in mode `r`
(`libvips/foreign/vipsload.c:130`). The file-length comparison at
`image.c:951` is inside mode `a`; although the fix also changes it, that
expression is not the ordinary `vipsload` entry path or a suitable root
anchor for this label. A proximity match at the new anchor still requires
issue-level source-to-sink review before counting exact coverage. This
edit does not rescore the historical pilot, which used the previous label
location, or label every defect in libvips.

`SAFE-LIBVIPS-BLOB-COPY-001` is a separate, selected-path control in
`libvips/iofuncs/header.c:1765-1784`. `vips_image_set_blob_copy` returns
for NULL input, zero length, or length above 100 MiB. A continuing
`size_t length` is at most 104857600, so `length + 1` fits on 32-bit and
64-bit platforms. It allocates that capacity, copies `length` bytes and
writes the NUL at index `length`. `vips_malloc` delegates to `g_malloc0`;
its local contract says it cannot fail and the caller also checks NULL.
This is a PASS for destination allocation arithmetic and capacity only,
assuming `data` points to at least `length` readable bytes. It does not
clear source-buffer provenance across callers or the whole repository.

The selected source files have these SHA-256 digests at the pinned commit:

| File | SHA-256 |
| --- | --- |
| `libvips/iofuncs/image.c` | `84c15137463c68af75dad2c0c6c5ae0ce86f9f9760b90860e01e1a663e62665f` |
| `libvips/iofuncs/header.c` | `9636f56dc76bf65a372ce476fe136c0a340ac39862e6d752d7f7c877d7bd1acd` |
| `libvips/iofuncs/memory.c` | `c5ff1cdd4e5177807a9ff3b62b4508655d34bb7a0a5b6104980259557cd013a6` |
| `libvips/include/vips/image.h` | `69e4dae4f2d9bac3eacf2027cd18d57520c2804a949d84a216f4e8554177c5e6` |

The safe label is diagnostic: `safe_control_alerts` are proximity alerts,
not confirmed false positives. All unmatched candidates need human
adjudication. This is a new development control, not a held-out result or
an exhaustive negative-only repository.
