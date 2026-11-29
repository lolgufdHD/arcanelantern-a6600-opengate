# A6600 service memory dump: feasibility (2026-11-29)

Goal of a dump: read the **runtime RAM tables** the open-gate design patches live but that are not static
bytes in `av-cam.bin` — `reglist`, `timing_rt`, `size_rt`, `readout_*`, the T14 timing table
(0x64200000, stride 0x78), and the DFE state. These are needed to confirm the A6600's stock 4K geometry
and timing before porting the patch values.

## What the firmware offers (static RE of libsencore.so)

- libsencore exports `_Z10MemoryDumpPK12SenserPacket` (@ 0x14aa9) — a **native service command that reads
  camera memory**. It reads a flag byte at packet +9 (bit 0x10 selects a sub-mode), validates a length
  field, then reads an **offset and a size** from the packet body and returns that span of memory.
- Packet routing is the same senser framework as the file commands (`Parse` dispatches by packet type to
  `ProductInfoFunc`, `AdjustControlFunc`, `FileControl`, `MemoryDump`, …). The read-only kit's guard
  already names this command **packet type 0xff03** and **refuses it** on purpose.

So a memory dump is technically possible on the A6600 with the same USB/auth path the read-only check
already proved works.

## Why it is a real escalation, not a quick add-on

- It reads **arbitrary camera RAM**. The project's own read-only kit (`m6_check.py`) deliberately blocks
  0xff03 in its guard — memory dump is intentionally outside the "reads a few known files" contract.
- It needs a **new send path** (packet type 0xff03, not the `_sendAdjustControlPacket` 0x40 the kit uses)
  and the exact body layout (offset/size encoding, the +9 flag, max span per call, response framing) fully
  pinned first. The RE above is partial.
- Like K1, it would have to be built as its own tool with an **offline simulator + self-test**, and fired
  at the camera only behind an explicit gate — it is still read-only (no writes), but unproven.

That is a sub-project of roughly the size of the K1 read-only check.

## Lower-risk alternative that gets most of the value now

The **ROM-side** tables (timing/size/fe_rec/dfe) live in `av-cam.bin` and need **no camera at all**: pin
them by value-search (candidates already found — see `patch_sites.md`: geometry 4000/3376 near
0x63e2e1xx, line period 836 near 0x63893xxx). That settles the A6600's stock 4K geometry and most of the
front-end tables. A live memory dump is mainly needed later, for the RT copies and DFE state during the
live-patch phase.

## Recommendation

Two honest options:
1. **ROM-first (no camera, no new risky tool):** finish pinning the ROM tables from `av-cam.bin`, confirm
   the A6600 stock 4K geometry/timing, and map as many of the 35 blocks as the file allows. Defer the RAM
   dump until the live-patch phase.
2. **Build the dumper:** finish reversing the 0xff03 body layout, build a read-only `mem_dump` tool with an
   offline sim + self-test, then run it on the camera behind an explicit gate. Bigger, and it reads
   arbitrary RAM.

Given the A7 III open gate is itself unsolved, option 1 moves the A6600 groundwork forward with the least
risk; the dumper is best done with the project maintainer's tooling and knowledge of the 0xff03 layout.
