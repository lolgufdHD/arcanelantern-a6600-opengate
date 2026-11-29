# A6600 secure boot of /system — read-only investigation (2026-11-29)

Question: does the camera verify `/system` (`nflasha3`, `av-cam.bin`) at boot, so a modified image
would be rejected? This decides whether a permanent-reflash open-gate attempt could ever run.

All static, from the 1.10 firmware image. **No definitive answer is possible from the update alone**
(see "the gap"), but the evidence points one way.

## Evidence

1. **Update-package integrity is CRC32, not signatures.** Each section's `*.sum` sidecar is CSV text like
   `index,5a1b4568,004b1800,…,name` — a CRC32 plus size/owner per entry (`part_image.sum`,
   `partconf.sum`, `appli.sum`). That detects corruption; it is not cryptographic authentication, and it
   is trivially recomputable. So at the section layer the firmware uses integrity checks, not signatures.

2. **`av-cam.bin` carries no self-contained signature that I can find.**
   - The `ORIL` header at file +0x04 is a plain **section-address vector** (0x635c6044, …, then ARM code
     at +0x30), not a signature or hash table.
   - The file **tail** is a table of VAs (`0x63ccae5b`, `0x63d492c5`, …) + zero padding — a pointer table,
     not a ~256-byte RSA signature blob (no high-entropy trailing blob; no PEM/`BEGIN`; tail is structured).
   - `RSA`/`rsa`/`sign`/DER-`30 82` markers do appear, but clustered in an app code/string region
     (~0x89xxxx–0x95xxxx) — the application's own crypto (TLS, update/lens-firmware checks), not a
     verifier of av-cam itself.

3. **The verifier, if any, is below the updatable layer.** The thing that loads `av-cam` is the
   loader/bootloader, which the update **does not flash**: `0700_part_image` only carries `nflasha3`
   (/system), `nflasha5` (/wbi), `nflasha7` (/rootfs), `nflasha15` (/usr). The boot/loader partition
   (`nflasha1`, raw) and `/cert` (`nflasha12`) are **not in the package**. `/rootfs` is a plain Linux
   (busybox, glibc 2.11.2) whose `/sbin/init` just mounts and launches — no signature check of /system
   visible there.

## The gap (why this isn't definitive)

Because the loader and `/cert` are not in the update, the image cannot prove a negative: a first-stage
loader could still hold a hash/signature of av-cam and refuse a modified one. What the image does show is
that **av-cam itself is not signed in a way it carries with it**, and the update path authenticates at the
outer `.dat` container (Sony's keyed FirmwareData), not per-partition at the section layer.

Read together, this is **consistent with the BIONZ X generation not enforcing per-boot signature
verification of the application partition** — i.e. a CRC-corrected, minimally-modified av-cam could plausibly
run — but it is not proof.

## How to get a definitive answer (both without open-gate risk)

1. **Read-only, decisive:** dump the camera's boot/loader partitions and disassemble them for a SHA/RSA
   verify of the /system image. These partitions live on the camera but are absent from the update, so they
   have never been examined here. **Tool built (2026-11-29):** kit 3,
   `a6600/windows/tools/camera_tests/K3_partition_read/m6_dump.py` (launcher `dump_partitions.cmd`). It
   reads `/dev/nflasha1`, `/dev/nflasha4`, `/dev/nflasha7` over the **same proven GET_FILE2 path** as the
   read-only check — NOT the MemoryDump 0xff03 command — and writes nothing. Offline self-test green (11/11),
   guard refuses writes/delete/format/0xff03/unlisted paths. Not yet run on an A6600 (gated by
   `--first-hardware-run`).
2. **Empirical, higher-risk:** write back a **CRC-corrected but byte-unchanged** `/system` and confirm the
   camera still boots (the recovery round-trip from the brick-risk note). If an identical-but-rewritten
   image boots, the loader isn't signature-gating on content hash. Only attempt with the full backup +
   proven restore path in place.

## Partition read attempted on-camera (2026-11-29) — safe path cannot reach raw partitions

Kit 3 ran end to end on the A6600 (auth OK, mount OK, read-only, clean unmount, nothing written). Result:
**/dev/nflasha1, /dev/nflasha4, /dev/nflasha7 each returned status 0 but 0 bytes** (SHA of empty).

Why: the GET_FILE2 file path sizes a target with `stat()`, and raw device nodes report size 0 (same as
/proc/cpuinfo in kit 1), so it reads nothing. Regular files (e.g. av-cam.bin, 16 MB) read fine. **So the
proven, safe read primitive cannot dump raw flash partitions** — confirmed on the camera, not just feared.

Reaching the loader therefore needs a different, more invasive primitive:
- the **MemoryDump command (0xff03)** — offset+size reads of memory, which the kit deliberately blocks;
  and note it reads *memory*, not necessarily resident flash, so it may still not yield the flash loader;
- or a **raw flash/block read** command (candidates seen in libJiritsu: `cmd_high_capacity_get_file`),
  which needs its own RE and a new send path.
Both are K1-sized sub-projects that read arbitrary camera memory/flash. This is the point to coordinate
with slicey64/ArcaneLantern (who have the A7 III RE) rather than build ever-more-invasive readers solo.

## Raw-flash-read explored (2026-11-29, static) — exists in principle, large build

- libJiritsu imports **no `pread`/`lseek`**; it has `__xstat`, `open`, `read`, `mmap`. The ordinary file
  read is stat-sized → raw device nodes (stat 0) yield nothing. Confirmed as the reason kit 3 got 0 bytes.
- `cmd_high_capacity_get_file` (@0x6f25) is **not a simple length read**: it is a chunked transfer
  sub-protocol (a byte at packet +0x1a selects one of ~10 sub-ops via a jump table, with states like
  "FREEZE" and its own framing). An offset/length read that would bypass stat *may* live inside it, but
  extracting it and building a working raw-flash reader is a large RE + build with uncertain payoff (and it
  is an increasingly powerful arbitrary-read capability on the device).

**Decision:** stop solo-escalation here. slicey64/ArcaneLantern already dump camera memory/partitions for
their A7 III RE (their docs cite dumps of rt_t18 etc.), so the sensible path is to use/ask for their dumper
rather than re-derive the high-capacity protocol and build an arbitrary-flash reader alone.

## Bottom line for the reflash question

No signature on av-cam itself, CRC-only at the update layer. That *leans toward* a modified image being
runnable, which is the premise the open-gate reflash would need — but the loader partition must be read
(step 1) to be sure before risking a write. This stays firmly in "coordinate with slicey64/ArcaneLantern
and read `nflasha1` first" territory.
