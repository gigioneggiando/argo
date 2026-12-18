# DS4 imatrix safe-site control

`SAFE-DS4-IMATRIX-NAME-001` is a selected-path development control at
[`gguf-tools/deepseek4-quantize.c:775`](https://github.com/antirez/ds4/blob/80ebbc396aee40eedc1d829222f3362d10fa4c6c/gguf-tools/deepseek4-quantize.c#L775)
in the case's pinned commit
`80ebbc396aee40eedc1d829222f3362d10fa4c6c`. The full file's Git blob
is `3955b43526b01d27bfcecbe6b9b8f69b81c645eb` and SHA-256 is
`2362a2b13df51b28e79893099e3f6569eca4e432a57f8b7ea3a82b59c022e513`.

`imatrix_load` reads the name length as `int32_t`, rejects values outside
1–4096 at line 774, then allocates `(size_t)len + 1` at line 775. The
addition is 2–4097 in `size_t` on 32-bit and 64-bit builds. `xmalloc`
exits on allocation failure, `fread` requests only `len` bytes into
`len + 1` capacity, and `name[len]` writes the terminator within that
allocation. A short read exits before the terminator. This verdict covers
the name allocation and copy only. It does not certify the other imatrix
fields, the whole file, or the whole repository.

The site was found by a lexical scanner and reviewed directly against the
pinned public source before this label was added. DS4 had appeared in
earlier prompt experiments, so this is a **development** control, not a
fresh held-out project. Automatic `safe_control_alerts` are proximity
alerts; a nearby finding needs mechanism-level human review.
