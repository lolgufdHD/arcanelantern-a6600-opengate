# A6600 service protocol: static analysis (2026-11-29)

Goal: confirm (or correct) the four parts of the read-only check (`m6_check.py`) that were inherited from
the A7 III kit and not yet checked against the A6600's own firmware. All findings are from static reading
of the **A6600 firmware 1.10** libraries, unpacked from `Update_ILCE6600V110.exe`:

- `.../nflasha15_unpacked/lib/libsencore.so` (349760 B) — the service framework and command router
- `.../nflasha15_unpacked/lib/libJiritsu.so` (166616 B) — the file/mount command handlers

Both are 32-bit ARM, Thumb, **not stripped** (full `.dynsym` with function names). Tool: `armdis.py`
(capstone + pyelftools), read-only. Nothing was run on a camera.

## 1. Service command codes — CONFIRMED

libsencore `.rodata` holds the command routing table: rows of `… <u16 category> <u16 code> <name>`.
Category `0x1001` rows, read directly from the A6600 1.10 libsencore:

| code | name | in the kit's allow-list? |
|---|---|---|
| 0x4001 | JIRITSU_MODE | no |
| **0x4002** | **JIRITSU_MOUNT** | **yes** (the two mount payloads) |
| 0x4003 | JIRITSU_FORMAT | no (guard refuses) |
| 0x4004 | JIRITSU_START | no |
| 0x4005 | JIRITSU_DEBUG | no |
| 0x4006 | JIRITSU_FIRMUP | no |
| 0x4007 | JIRITSU_SET_FILE | no (write) |
| 0x4008 | JIRITSU_GET_FILE | no |
| 0x4009 | JIRITSU_FILE_DELETE | no |
| 0x400a | JIRITSU_GET_FILELIST | no |
| 0x400b | JIRITSU_GET_FILE_HASH | no |
| 0x400c | JIRITSU_COMPARE_MEDIA | no |
| 0x400d | JIRITSU_GET_VERSION | no |
| 0x400e | JIRITSU_FACTORY | no |
| **0x400f** | **JIRITSU_SET_FILE_PATH** | **yes** |
| 0x4010 | JIRITSU_SET_FILE2 | no (write; guard refuses) |
| **0x4011** | **JIRITSU_GET_FILE2** | **yes** |
| 0x4012 | JIRITSU_FILE_DELETE2 | no (delete; guard refuses) |

The three codes the kit sends (0x4002, 0x400F, 0x4011) match exactly, and the destructive codes the
guard refuses (0x4010 write, 0x4012 delete, 0x4003 format) are confirmed to be exactly those operations.
This table is identical in shape to the A7 III's (same names, same codes).

## 2. MOUNT semantics and the 0x10000004 status — CONFIRMED

`libJiritsu.so cmd_mount` @ 0x64e9 (disassembled):

- reads the **area byte at offset +0x1c** and the **action byte at +0x1d** of the packet struct;
- **area 0, action 0** → mounts `/dev/nflasha6` on `/tmp/jiritsu` (both strings resolved from the
  PC-relative loads in the function);
- **area 0, action 1** → unmounts `/tmp/jiritsu`;
- any other area/action → error status (0x10000201 etc);
- **on mount failure it writes status `0x10000004`** into the result — this is exactly the
  `WORK_AREA_UNMOUNTED` constant the check uses to detect "the work partition could not be mounted".

So the kit's `MOUNT_WORK_AREA = 00 00`, `UNMOUNT_WORK_AREA = 00 01` and `WORK_AREA_UNMOUNTED = 0x10000004`
are correct for the A6600.

## 3. Work partition and paths — CONFIRMED

From the same `cmd_mount` strings plus `get_access_filename` / `get_jiritsu_area_filename`:
the work area is `/dev/nflasha6`, mounted at `/tmp/jiritsu`, and file paths are built relative to it
(the `../..` prefix the kit sends in SET_FILE_PATH). `.rodata` is full of `/tmp/jiritsu/...` paths.

## 4. Authentication — CONFIRMED (framework), hardware-dependent (acceptance)

libsencore exports the whole PMCA-RE-compatible senser framework, with the same C++ symbol names as the
A7 III: `WorkerThreadManager::start_authentication`, `Usb::onCompleteAuthentication`, `ProductInfoFunc`
(READ_HASP), `AdjustControlFunc` (the 0x40 adjust packets), `FileControlFunc`, and the
DispatchCommand / HostCommunicationCommand / PluginCommand command machinery. PMCA-RE's senser
authentication is a shared challenge algorithm (a deliberately faulty SHA-1 over a sequence,
`crypto.sha1_faulty`), not a per-model key, which is why one key set unlocks this whole camera
generation. The A6600 (CXD90045) is the same generation as the A7 III.

**Caveat:** that the camera *accepts* the handshake, and that `/dev/nflasha6` carries a mountable
filesystem on a retail A6600, can only be proven on hardware. This matches the A7 III's own P8
("medium confidence … whether nflasha6 holds a valid FAT on a retail camera is unknown").

## Conclusion

All three concrete protocol constants are confirmed from the A6600 1.10 firmware, and the auth/command
framework is the same as the A7 III's. The remaining uncertainty is purely hardware behaviour, which is
what the first real `check_readonly` run on an A6600 is for. The run is still gated behind an explicit
"first hardware run" acknowledgement in `m6_check.py`, because it has never been run on an A6600.

## Hardware run — CONFIRMED on a real A6600 1.10 (2026-11-29)

`check_readonly` ran end to end on a connected A6600 (firmware 1.10). Everything the static analysis
predicted held, including the two parts that could only be proven on hardware:

- **Service-mode switch accepted:** mass storage 054C:0D0E → service device 054C:0336.
- **Authentication passed** (PMCA-RE senser handshake); READ_HASP returned 88 bytes.
- **MOUNT succeeded** (payload 00 00 → reply 0x00000000): `/dev/nflasha6` *is* mountable on a retail
  A6600 — the one point the A7 III had only at medium confidence. Unmount (00 01) also returned 0.
- **All five required files equal the 1.10 update** (verdict: 1.10 CONFIRMED):

  | path | bytes | sha256 (first 16) |
  |---|---|---|
  | /usr/share/pmbp/DeviceInfo.xml | 517 | e44713178fad9708 |
  | /usr/lib/libJiritsu.so | 166616 | 5fed874e1b3092e8 |
  | /usr/lib/libsencore.so | 349760 | bebdf7ba6fc14b27 |
  | /usr/codec/vcd_firmware.bin | 5445340 | 18b06ba859d7849c |
  | /system/av-cam.bin | 16825940 | c17bdd14bb3f51ab |

- **/setting/DmmConfig.bin read from the camera** (not in the update): **77108 bytes, SHA-256
  `3e68b4f482ba24fc...`** (A7 III's was 76524 B). Saved in the session folder; useful for the
  write-phase port. A single camera's copy may hold per-unit data, so this is "from this camera", not
  yet established as model-constant.
- /proc/cpuinfo and /proc/iomem came back empty, as predicted.
- Unmount + stop ran; camera returned to mass storage 054C:0D0E. Nothing was written.

Session folder (manifest, transcript, saved small files incl. DmmConfig.bin and hasp.bin):
`a6600/windows/camera_private/M6K1v1_20261129T131736Z_check/`.

Note on setup: the service device 054C:0336 needs its own libusb-win32 driver (Zadig), installed
while the camera is in service mode. Re-plugging the camera returns it to mass storage and removes the
0336 device, so install its driver without unplugging after the mode switch.

## How to reproduce

```
python -I a6600/analysis/armdis.py <libsencore.so> --str JIRITSU_MOUNT      # the routing table rows
python -I a6600/analysis/armdis.py <libJiritsu.so> cmd_mount                 # the mount handler
python -I a6600/analysis/armdis.py <libJiritsu.so> --sym cmd_                # list command handlers
```
(libraries are under `firmware/unpacked/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/`.)
