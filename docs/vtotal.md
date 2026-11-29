# A6600 VTOTAL generator — located (2026-11-29)

Cross-referenced against slicey64/a7iii (A7 III 4.04), which proved open gate freezes on the receiver
**VTOTAL** and that VTOTAL is software-computed in code (A7 III generator `FUN_63b74f28` @ 0x63b74f28,
base constant `0x1296`=4758, VTOTAL assembler with `+0x1000` baseline at `FUN_63b652d0` / `0x63b65f48`),
so a RAM data-patch kit cannot reach it. This note finds the A6600 equivalent.

## Found

**A6600 VTOTAL base generator: function @ ~`0x63b7794c`** (flat VA; same 0x63b7xxxx neighbourhood as the
A7 III's 0x63b74f28). It is the mode-timing generator: it selects per-mode/per-TV-system raster base
constants and stores them into a timing entry at `r8` (`strh ip,[r8,#6]`, plus `[r8]`, `[r8+0x1c]`,
`[r8+0x1e]` — a ~0x34-byte V-timing entry, matching the A7 III `rt_t18` 52-byte stride).

Base constants it selects (identical family to the A7 III):
- **`0x1296` = 4758** — NTSC 4K base, `movw` literals at **0x63b77d90, 0x63b77dc0, 0x63b77e38, 0x63b78354**.
- `0x1396` = 5014, `0x1496` = 5270 — other TV systems / modes (PAL at 0x14xx, as on the A7 III).
- sibling raster fields `0x12a5/0x12e8`, `0x13a5/0x13e8`, `0x14a5/0x14e8`; H-periods `0xf00/0xe60/0xd00/0x1000`.

This is structurally the same mechanism as the A7 III: the receiver V-timing base is a **code literal**,
assembled at Movie-mode init, not a persistent data table.

## Implication (the wall applies to the A6600)

slicey64 proved on an A7 III that a **code** patch to this arithmetic (`0x63b65f48` immediates) **reverts**
— the camera restores executable bytes — while a data patch in the same apply persisted. The A6600 keeps
the VTOTAL base in the same class of code (0x63b7xxxx), so the ArcaneLantern RAM-patch kit cannot
persistently change it on the A6600 either. **Open gate on the A6600 via the temporary-patch method is
blocked for the same reason as on the A7 III.** The only lever is a permanent firmware reflash of these
immediates (brick risk, out of scope here).

Not yet pinned (and not needed to establish the wall): the A6600's VTOTAL *assembler* (the `+0x1000`
baseline function, A7 III `FUN_63b652d0`) — the `#0x1000/#0x400` add/sub was not in the 0x63b5xxxx window
scanned; it likely sits elsewhere or uses register-loaded constants. The base generator above is enough.

## Reproduce
```
# movw rX,#0x1296 pattern = bytes 41 f2 96 2? ; search av-cam.bin, then Thumb-disassemble ~0x63b7794c
# av-cam: firmware/unpacked/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
```
