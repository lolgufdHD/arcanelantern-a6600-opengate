# A6600 open-gate patch sites: mapping groundwork (2026-11-29)

> ## REALITY CHECK (2026-11-29, from slicey64/a7iii docs)
> Independent A7 III (4.04) reverse-engineering (github.com/slicey64/a7iii, crediting ArcaneLantern)
> traced the open-gate freeze to its root and proved a hard stop for the temporary-patch method:
> - The freeze is the **receiver VTOTAL**: the taller open-gate frame emits ~3826 lines but the receiver's
>   VTOTAL stays **3734**, so frame 1 never completes and frame 2 is never armed.
> - VTOTAL is **software-computed at Movie-mode init** (code `FUN_63b652d0` / `FUN_63b74f28`, baseline
>   `+0x1000` plus geometry deltas off the ROM constant `0x1296`=4758 at `0x63b65f48` etc.), **not** copied
>   from any capture-side table. So **none of the capture-side blocks mapped below move VTOTAL.**
> - On-camera (their test18): a **code** patch to the VTOTAL baseline **does not persist** — the camera
>   restores executable bytes in `0x63b6xxxx` (shadow/cached copy), while a **data** guard flag in the same
>   apply persisted. The K2 kit can only make **data** patches stick.
> - **Conclusion: open gate is not achievable with the ArcaneLantern RAM-patch kit** on the A7 III. The only
>   lever is code, reachable solely by a permanent firmware reflash (brick risk, out of scope).
>
> **Implication for the A6600:** same BIONZ X generation, same architecture, so the same wall almost
> certainly applies — the A6600 has its own VTOTAL generator in code, and the same "code patches don't
> persist" limit. Porting the capture-side tables (this document) is therefore **not** a path to working
> open gate by itself. What *is* data-patchable and actually works on the A7 III is a **4-byte sensor-window
> reposition** (reglist `0x646f0320 +0x10aa/+0x10c2/+0x10da/+0x10f2`) that shifts the 4K frame ~9%
> vertically — reversible, not open gate, but a real shippable tweak worth porting if a usable result is the
> goal. The mapping below stays valid as firmware groundwork and for the reflash path, but set expectations
> accordingly.


This is the start of relocating the A7 III open-gate design (`a7iii/.../K2_open_gate/helper/m3og_design.h`,
design `og_m3_v2`) onto the A6600 1.10 firmware. It is **groundwork, not a working design**. The A7 III
open gate itself is not solved (it freezes at test 18/19), so a finished A6600 port would inherit that.

## Anchor: the av-cam container matches

The A6600 1.10 `av-cam.bin` (16825940 B) begins with the **same ORIL container header and the same load
base `0x635c6000`** as the A7 III (`AVCAM_PHYS 0x035c6000`, `PAGES_VA 0x635c6000`; version string
"Ver.1.0.0"). So the two run in the same processor memory map. This is the one thing that transfers directly.

## What must be relocated (the work list)

The A7 III design changes 35 blocks. Roles in parentheses; VAs are **A7 III** addresses:

**Front-end / DFE generator tables (the core of open gate; this is where the A7 III freeze lives):**
`reglist` (main sensor/imager register table, RAM), `fe_rec_0a`/`fe_rec_19` (front-end mode records),
`dfe_rcv0/1` (receiver windows), `dfe_lnk0/1` (link-generator windows), `dfe_img0/1` (image-generator
windows), `dfe_of0` (output-format generator), `dfe_mux0`, `dfe_lnkw1x/3x` (link windows per sync mode),
`dfe_drv` (drive table / strip heights), `dfe_port5/6/9` (frame-memory ports), `dfe_trs_ntsc/pal`
(transfer). These carry the frame line counts (3442, 3506, 3534 …) whose 92-line mismatch is the A7 III bug.

**Timing / size tables (per TV system, NTSC slot 28 drive 0x1f, PAL slot 27 drive 0x89):**
`timing_rom/rt` (line period: A7 III **836** NTSC / **823** PAL), `timing_derived`, `size_rom/rt`
(sensor-window height: A7 III **3376** lines), `readout_a/b`. Plus runtime table T14 @ 0x64200000,
stride 0x78, HMAX field +8 = 525 for 4K.

Full table with sizes and per-test coverage: regenerate from `m3og_design.h` (`BLK_COMMON`, `BLK_SYS`).

## Why A7 III addresses do not translate directly

- The A6600 av-cam is smaller (16.8 vs 18.4 MB) and **differently laid out**. Reading each A7 III block's
  flat offset (`VA − 0x635c6000`) in the A6600 file gives either zeros (`fe_rec_0a` → all zero) or
  unrelated data (`timing_rom_ntsc` flat offset holds 1056/704, not 836/3376). None of the A7 III stock
  byte windows (from the `A0…A25` arrays) occur verbatim in the A6600 av-cam.
- av-cam is a **multi-section ORIL container**, and the `0x64xxxxxx` / RAM tables (`reglist`, `timing_rt`,
  `readout_*`, T14) are **runtime RAM**, not static bytes in the file at all — they are built on the camera
  and patched live. Those can only be located on the running camera (e.g. from a service dump), not in the file.

## The mapping method, and first A6600 candidates

Each block is relocated by searching the A6600 av-cam for its **characteristic values**, then confirming the
surrounding structure matches the A7 III table. Searching for the A7 III key numbers already surfaces
clustered candidates in the A6600 av-cam (static-ROM side):

| A7 III value | meaning | A6600 candidate region (u32 clusters) |
|---|---|---|
| 4000 + 3376 | sensor full height + 4K window height | **~0x63e2e124 … 0x63e2e630** (both values cluster here) |
| 836 | line period, NTSC | **~0x638923bc … 0x63893d38** |
| 823 | line period, PAL | **~0x63e1e152 … 0x63e1f15e** |

These are leads, not confirmations: each needs the full record structure checked against the A7 III block
and against the live RT tables. The A6600's own stock 4K geometry/timing may differ from the A7 III's
numbers (different model), so the first real step is to read the A6600's stock 4K values — best from a
service-mode memory dump of the running tables (the kit's K2 `dump` step on the A7 III did exactly this).

Tool for this: `a6600/analysis/armdis.py` (VA↔offset, string/pointer resolution) plus value-search as above.

## Honest scope

A full port is a large reverse-engineering project, one block at a time, and it reproduces the A7 III's
unsolved freeze. The A7 III design was generated from an internal map (`a7m3_map`, not public) built by
whoever reverse-engineered that camera. The fastest real path is the ArcaneLantern project itself
(Discord, linked from https://github.com/ArcaneLantern): the maintainer has that map and the generator,
and an A6600 on hand (this one, confirmed on 1.10) makes you a useful collaborator rather than someone
redoing the whole map alone.

## Confirmed A6600 ROM anchors (2026-11-29, ROM-first, no camera)

**Sensor-geometry table — found and read.** A per-mode table of 0x4c-byte records in `av-cam.bin`,
file region ~0x8680d8…0x86867c (flat VA ~0x63e2e0d8; true load VA pending the section map, but this sits
in the same 0x63e2xxxx neighbourhood as the A7 III size/geometry region). Record layout (u32):
`[height, hstep, ?, 1, flag, 0, cropX, …, width, …]`. Read values:

- **Full sensor readout: 6000 × 4000** (records at 0x63e2e124 / e170 / e1bc).
- **Stock 4K movie window: 6000 × 3376** (records at 0x63e2e5e4 and 0x63e2e630) — **the same window
  height (3376) as the A7 III.** So the A6600's 4K movie reads a 6000×3376 slice of the 6000×4000 sensor,
  and open gate has to raise that 3376 toward the full 4000, exactly as on the A7 III.
- Other modes in the same table: 2760, 1332, 1122, 986, 800, 684, 570, 438 (HD / S&Q / crop modes), some
  with width 1996 (binned/line-skipped) instead of 6000.

This is the A6600 equivalent of the design's `size_rom`/geometry sites, and it settles the stock 4K
geometry without touching the camera. The two 3376 records are the first concrete blocks to port.

**Line-period / timing table — not pinned by value.** The A7 III line period (836 NTSC / 823 PAL) does
**not** transfer: those u32 hits in the A6600 av-cam fall in code, not a table, and no {~800,~1700} table
sits near the geometry. The A6600 has its own 4K HMAX/line period. This table must be found structurally
(e.g. a stride table near the geometry) and its stock value is best read from the live RT tables (a
service dump) rather than guessed from the A7 III. Left open.

**Method note:** value-search works when the quantity is model-independent (sensor geometry 6000/4000/3376)
and fails when it is model-specific (line period). For the model-specific tables, a service memory dump of
the running camera (`memory_dump.md`) is the reliable source.

**DFE / front-end window region — found (2026-11-29).** The A7 III `dfe_*` blocks live in 0x63e1xxxx;
the A6600's analog is at flat VA **~0x63e1e080 … 0x63e1f200** (and repeats per mode/system). Confirmed by
a density scan for the A7 III DFE line-counts, then read directly — it is a real structured descriptor
table, not a ramp. (Caution learned: a plain density scan also lit up a **monotone ramp table at
~0x63e90c00** — 3170,3171,3172… — which contains every value by construction and is a false positive.
Filter out monotone rows.)

Read from the A6600 region, as {h,v}-style pairs per front-end stage:
- **Full-frame window 6000 × 4000 present** (record block at ~0x63e1ea88: 6048/6024/6000 × 4108/4024/4000)
  — this is the open-gate target geometry, already in the firmware's tables.
- **Image-generator count 3442** with v-totals 807 / 823 / 819 (block at ~0x63e1e110); 4K window heights
  **3392 / 3376**; smaller modes 1996×1122 etc.
- These are the **same DFE line counts as the A7 III** (3442, 3441, 3392, 3376), as expected since the
  4K sensor window (3376) is identical. So the A7 III DFE open-gate deltas are likely to transfer closely;
  each A6600 record still has to be matched to its A7 III `dfe_*` counterpart one by one.

Mapped so far: **geometry/size** (~0x63e2e0d8) and the **DFE/front-end window region** (~0x63e1e080).
Still to map: `reglist` (RAM), `fe_rec_0a/19`, the per-stage split of the DFE region into the design's
named blocks, and the timing/HMAX table (needs the camera's own value). The named-block split and the
exact open-gate deltas are what the non-public `a7m3_map` encodes for the A7 III.

## Reproduce

```
# inventory from the A7 III design
grep -E 'struct block|0x63|0x64' a7iii/.../K2_open_gate/helper/m3og_design.h
# value search in the A6600 av-cam (python): struct.pack('<I', 3376) etc., find in av-cam.bin
# av-cam path: firmware/unpacked/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
```
