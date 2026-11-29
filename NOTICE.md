# NOTICE — attribution and licensing

This project is licensed **GPL-3.0** (see `LICENSE`), as a derivative of the GPL-3.0 ArcaneLantern A7 III
open-gate kit.

## Upstream work this builds on

- **ArcaneLantern** — https://github.com/ArcaneLantern
  The A7 III (and other Sony Alpha/FX) open-gate research and the kit design this port follows. The USB
  first-contact / service-session layer under `windows/tools/camera_tests/CT1_usb_first_contact/` is taken
  from the ArcaneLantern A7 III kit (`a7iii-open-gate-test`), GPL-3.0, and used largely unchanged.
  The A7 III open-gate *design data* (the `m3og` patch blocks) is **not** included here.

- **slicey64/a7iii** — https://github.com/slicey64/a7iii
  Independent A7 III reverse engineering and documentation. The receiver-VTOTAL root cause and the
  "code patches don't persist" result (which this project confirms applies to the A6600) are theirs.

- **ma1co / sony-pmca-re** — https://github.com/ma1co/sony-pmca-re
  The service-mode USB protocol and public authentication keys, vendored under
  `windows/tools/third_party/sony-pmca-re/` with its own license (`LICENSE.txt` there) and `PINNED.json`.

- **ma1co / fwtool.py** — https://github.com/ma1co/fwtool.py
  Used to decrypt/unpack the Sony firmware `.dat` (not included here; run it yourself).

## Original to this repository

Written for this port (GPL-3.0):
- `windows/tools/camera_tests/K1_readonly/m6_check.py`, `expected_110.json`, `predictions.json`
- `windows/tools/camera_tests/K3_partition_read/m6_dump.py`
- `tools/packman_list.py`, `tools/armdis.py`
- all of `docs/`
- the `windows/*.cmd` launchers

## Not included (deliberately)

- Any Sony firmware bytes: `av-cam.bin`, unpacked partition images, the updater `.exe`/`.dat`.
- Any camera-read data (product info, per-unit `DmmConfig.bin`, partition images).
- The A7 III `m3og` open-gate patch design.

Supply the official ILCE-6600 1.10 updater yourself to reproduce the firmware analysis.

## Co-authorship

Prepared with Claude Code (Anthropic). Firmware analysis is static and read-only; all on-camera runs
write nothing and are reversible by a cold boot.
