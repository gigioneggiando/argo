# Coturn Prometheus certificate read: selected safe path

`SAFE-COTURN-PROM-CERT-001` is a development control at
[`src/apps/relay/prom_server.c:171`](https://github.com/coturn/coturn/blob/f3ef47fbaafbb13edc6232408e0111ae7b95e81b/src/apps/relay/prom_server.c#L171)
in the case's pinned commit `f3ef47fbaafbb13edc6232408e0111ae7b95e81b`.
The full file's Git blob is `9783a7fef0295a710ab97db4d7340886a1737bad`;
its SHA-256 is `bff82447fe70c3d74251b2709a745d93abeb6b9f27fc740103d9b48c04e9ff1d`.

`prom_read_file` reads a locally configured PEM certificate or key. After
`fseek`, it accepts `ftell` only when the signed `long size` is nonnegative.
On the supported conventional 32-bit and 64-bit C data models, `size_t` can
represent every nonnegative `long`, and `(size_t)size + 1` does not wrap.
`fread` requests at most `size` bytes into that allocation. The terminator
at `buf[size]` is written only after an exact read, within the extra byte;
on a short read, the buffer is freed and no terminator is written.

`turn_malloc` deliberately aborts on a nonzero allocation failure. That
behavior is outside this control's arithmetic and buffer-capacity verdict:
this label makes no availability claim for an enormous local certificate
file. It also makes no claim about other Coturn readers, the IPv6 ACL
finding, or whole-repository safety. A nearby automatic safe-site alert
requires mechanism-level review. This public source was inspected after
candidate discovery, so this row is a development control, not a held-out
precision result.
