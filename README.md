# Arcane Lantern — A6600 open-gate port & analysis

Reverse-engineering and a read-only test kit for the **Sony A6600 (ILCE-6600), firmware 1.10**, working
toward open-gate (full-height 3:2) video. A port of the [ArcaneLantern](https://github.com/ArcaneLantern)
A7 III work to the A6600, with independent analysis cross-referenced against
[slicey64/a7iii](https://github.com/slicey64/a7iii).

**Status (2026-11-29): groundwork + read-only validation done; open gate is blocked on this generation.**
The A6600 is BIONZ X, same generation as the A7 III. Independent A7 III work proved the open-gate freeze is
the receiver **VTOTAL**, which is computed in code at Movie-mode init and cannot be persistently changed by
the temporary RAM-patch method (code patches revert on-camera). This A6600 analysis found the same VTOTAL
generator and the same wall. Full open gate would need a permanent firmware reflash (brick risk) — out of
scope here. See [`docs/`](docs/).

> **No Sony firmware is included in this repo.** No `av-cam.bin`, no unpacked partitions, no camera dumps.
> You must supply the official ILCE-6600 1.10 updater yourself to reproduce the firmware analysis.

## What works and is verified

- **Read-only service-mode check (kit 1)** — confirmed on a real A6600 1.10: switches to service mode,
  authenticates, reads a handful of firmware files, and verifies them against the 1.10 update
  (`VERDICT 1.10 CONFIRMED`). Writes nothing; a cold boot reverts everything. See
  [`windows/tools/camera_tests/K1_readonly/m6_check.py`](windows/tools/camera_tests/K1_readonly/m6_check.py).
- **Read-only partition probe (kit 3)** — reads `/dev/nflashaN` over the same path; confirmed on-camera
  that raw partitions read as 0 bytes (the file path is `stat()`-sized), i.e. the safe path cannot dump the
  loader. See [`windows/tools/camera_tests/K3_partition_read/m6_dump.py`](windows/tools/camera_tests/K3_partition_read/m6_dump.py).
- **Static analysis tools** — [`tools/packman_list.py`](tools/packman_list.py) (unpacks Sony's newer
  `PackmanExtractor` updater layout so the inner `.dat` can be fed to
  [ma1co/fwtool.py](https://github.com/ma1co/fwtool.py)) and [`tools/armdis.py`](tools/armdis.py) (ARM/Thumb
  disassembly helper with literal-pool/string resolution).

## Findings (in `docs/`)

| doc | what |
|---|---|
| [FINDINGS.md](docs/FINDINGS.md) | service protocol confirmed (command codes, MOUNT, 0x10000004) — static **and** on-camera |
| [patch_sites.md](docs/patch_sites.md) | the 35 A7 III open-gate blocks, the A6600 geometry table (6000×4000; 4K = 6000×3376) and DFE region, and the REALITY CHECK (RAM-patch method can't do open gate) |
| [vtotal.md](docs/vtotal.md) | the A6600 VTOTAL generator (~`0x63b7794c`, base `0x1296`=4758) — the wall, confirmed |
| [secure_boot.md](docs/secure_boot.md) | av-cam carries no self-signature; update integrity is CRC32; the loader needs a more invasive read to settle secure-boot definitively |
| [memory_dump.md](docs/memory_dump.md) | the MemoryDump (0xff03) command and why a dump is a separate, more invasive build |

## Safety

Everything here is **read-only** and writes nothing to the camera; a cold boot (battery out ~10 s) reverts
any temporary service-mode state. The real runs are gated behind `--first-hardware-run`. This repo does not
contain, and this project does not perform, any permanent firmware write. See the brick-risk discussion in
`docs/secure_boot.md` before even considering a reflash.

## Running (your own A6600 on 1.10)

Requires Python 3.10+ and, for the live runs, the libusb-win32 driver via Zadig and the camera in Mass
Storage mode. The upstream CT1 USB layer and the `sony-pmca-re` library are vendored under
`windows/tools/` (see NOTICE.md). Offline, no camera:

```
cd windows
setup.cmd
dump_selftest.cmd        REM and: python -I -B tools\camera_tests\K1_readonly\m6_check.py --selftest
```

Live runs (`check_readonly.cmd`, `dump_partitions.cmd`) are read-only and documented in the scripts.

## Credits

Builds on **ArcaneLantern** (the A7 III open-gate work and kit design), **slicey64/a7iii** (independent
A7 III RE and the VTOTAL root-cause), and **ma1co / sony-pmca-re** (service-mode USB). See NOTICE.md.
