"""A6600 (ILCE-6600, firmware 1.10) kit 3 v1: read raw flash partitions. READ-ONLY. No camera file, setting
or memory is written.

Why this exists: to answer the secure-boot question (does the loader verify /system?) the boot/loader
partitions must be read — they are on the camera but not in the firmware update. It also produces the
partition backup the brick-risk note requires before any reflash is ever attempted.

How it reads: the SAME proven, guard-allowed path as the read-only check (kit 1) — Jiritsu MOUNT of the
service work area, then SET_FILE_PATH + GET_FILE2 — pointed at the raw device nodes `/dev/nflashaN`
instead of regular files. It does NOT use the MemoryDump command (packet type 0xff03), which the guard
still refuses. Only READ_HASP / MOUNT / SET_FILE_PATH / GET_FILE2 can leave the PC. Every write, delete,
format and firmware command is refused before a byte is sent.

Partitions read (small, boot-relevant first; see mount.conf):
  /dev/nflasha1  (vfat 8 MB)   /dev/nflasha4  (raw 12 MB)   /dev/nflasha7  (/rootfs raw 8 MB)
These are the candidates for the first/second-stage loader that launches /system. Larger data partitions
(/usr 314 MB, /wbi 62 MB) are not read here.

Whether a raw /dev node is readable over GET_FILE2 is confirmed on the camera by this run: the kit 1 check
already read device-ish paths (/proc/cpuinfo). If a partition answers a non-zero status it is recorded and
the run continues.

  python -I -B m6_dump.py --selftest                      offline, simulated camera
  python -I -B m6_dump.py --dry-run                       list exactly what would be sent
  python -I -B m6_dump.py --list                          show Sony USB devices; sends nothing
  python -I -B m6_dump.py --go --firmware-shown 1.10 --first-hardware-run
"""
import argparse
import contextlib
import hashlib
import io
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CT1 = HERE.parent / "CT1_usb_first_contact"
K1 = HERE.parent / "K1_readonly"
sys.path.insert(0, str(CT1))
sys.path.insert(0, str(K1))
import ct1_common as c                 # noqa: E402
import ct1_stage2_service as s2        # noqa: E402
import m6_check as k1                  # noqa: E402  reuse proven protocol constants + helpers

KIT = "m6kit3_v1"
TEST = "M6K3v1"
EXPECTED_MODEL = "ILCE-6600"
EXPECTED_FIRMWARE = "1.10"

# Raw partitions to read, as device paths. Boot/loader candidates first (small). From mount.conf.
PARTITIONS = (
    ("/dev/nflasha1", True),    # vfat 8 MB
    ("/dev/nflasha4", True),    # raw 12 MB  (likely loader area)
    ("/dev/nflasha7", True),    # /rootfs raw 8 MB
)

# Reuse kit 1's mount constants and wire() unchanged.
MOUNT_WORK_AREA = k1.MOUNT_WORK_AREA
UNMOUNT_WORK_AREA = k1.UNMOUNT_WORK_AREA
WORK_AREA_UNMOUNTED = k1.WORK_AREA_UNMOUNTED
wire = k1.wire

PATHS = tuple(wire(p) for p, _r in PARTITIONS)

# Same four-command allow-list as kit 1, but SET_FILE_PATH is restricted to the partition device paths here.
RULES = {
    (c.PFUNC_PRODUCT_INFO, 0x0000, 0x001F): ("READ_HASP", lambda p: p == b"\x00"),
    (c.PFUNC_ADJUST, 0x1001, 0x4002): ("JIRITSU_MOUNT", lambda p: p in (MOUNT_WORK_AREA, UNMOUNT_WORK_AREA)),
    (c.PFUNC_ADJUST, 0x1001, 0x400F): ("SET_FILE_PATH", lambda p: p[:1] == b"\x00" and p[1:] in PATHS),
    (c.PFUNC_ADJUST, 0x1001, 0x4011): ("GET_FILE2", lambda p: p == b"\x00\xff\x00"),
}


def safe_name(path):
    return path.strip("/").replace("/", "_")


def read_all(session, camera):
    rows = session.results["partitions"] = []
    for path, required in PARTITIONS:
        session.say("Reading %s" % path)
        row = {"path": path, "required": required}
        rows.append(row)
        try:
            status, data = k1.read_file(camera, path)
        except c.GuardRefusal:
            raise
        except Exception as exc:
            row["error"] = "%s: %s" % (type(exc).__name__, exc)
            session.say("  no answer: %s" % row["error"])
            raise c.StopTest("a partition read got no answer; stopping")
        row.update(status=status, bytes=len(data))
        if status != 0:
            row["error"] = "GET_FILE2 status 0x%08x" % (status or 0)
            session.say("  %s (not readable this way)" % row["error"])
            continue
        digest = hashlib.sha256(data).hexdigest()
        row["sha256"] = digest
        if data:
            session.save_bytes("part_%s.bin" % safe_name(path), data)  # full partition image
        session.say("  status 0, %d bytes, SHA-256 %s" % (len(data), digest[:16]))
    ok = [r for r in rows if r.get("status") == 0]
    session.results["verdict"] = "read %d of %d partitions" % (len(ok), len(rows))
    session.say("Verdict: " + session.results["verdict"])


def body(session, camera):
    hasp = camera.readHasp()
    session.results["hasp_bytes"] = len(hasp)
    session.say("Mounting the service work area (Jiritsu MOUNT: /dev/nflasha6 on /tmp/jiritsu)")
    k1.jiritsu_mount(session, camera, MOUNT_WORK_AREA, "mount")
    try:
        read_all(session, camera)
    finally:
        session.say("Unmounting the service work area (Jiritsu MOUNT, unmount form)")
        k1.jiritsu_mount(session, camera, UNMOUNT_WORK_AREA, "unmount")


# ------------------------------------------------------------ simulated camera

def sim_files():
    files = {}
    for path, _r in PARTITIONS:
        seed = hashlib.sha256(path.encode()).digest()
        files[wire(path)] = (seed * 64)[:4096]   # stand-in partition bytes
    return files


def a6600_senser(files, mount_ok=True):
    import ct1_sim

    class S(ct1_sim.SimDriver):
        def __init__(self):
            super().__init__("senser", files=files, rules=RULES)
            self.mounted = False
            self.mount_calls = []

        def _handle(self, pfunc, body):
            try:
                name = c.classify_service_packet(pfunc, body, self.rules)
            except c.GuardRefusal:
                return super()._handle(pfunc, body)
            if name == "JIRITSU_MOUNT":
                self.mount_calls.append(bytes(body[4:]))
                if bytes(body[4:]) == MOUNT_WORK_AREA:
                    self.mounted = mount_ok
                    return 0, struct.pack("<I", 0 if mount_ok else WORK_AREA_UNMOUNTED)
                self.mounted = False
                return 0, struct.pack("<I", 0)
            if name == "GET_FILE2" and not self.mounted:
                return 0, struct.pack("<I", WORK_AREA_UNMOUNTED)
            return super()._handle(pfunc, body)

    return S()


def sim_run(files, **kw):
    import ct1_sim
    c.use_pmca()
    session = c.Session("sim", write=False, test=TEST)
    msc = ct1_sim.SimDriver("msc")
    senser = a6600_senser(files, **kw)
    with contextlib.redirect_stdout(io.StringIO()):
        s2.phase_a(session, msc)
        try:
            s2.service_session(session, senser, lambda cam: body(session, cam), RULES)
        except c.StopTest as exc:
            session.results["stopped"] = str(exc)
    return session, msc, senser


def selftest():
    failures = []

    def check(name, ok):
        print("%-62s %s" % (name, "pass" if ok else "FAIL"))
        if not ok:
            failures.append(name)

    def sent(session):
        return [(e["name"], bytes.fromhex(e["hex"])[4:]) for e in session.events if e["kind"] == "service_out"]

    files = sim_files()
    session, msc, senser = sim_run(files)
    rows = session.results.get("partitions", [])
    check("reads all %d partitions" % len(PARTITIONS), len(rows) == len(PARTITIONS))
    check("every partition read status 0", all(r.get("status") == 0 for r in rows))
    names = [n for n, _ in sent(session)]
    check("only READ_HASP / MOUNT / SET_FILE_PATH / GET_FILE2 sent",
          set(names) <= {"READ_HASP", "JIRITSU_MOUNT", "SET_FILE_PATH", "GET_FILE2"}
          and names.count("GET_FILE2") == len(PARTITIONS) and names.count("JIRITSU_MOUNT") == 2)
    check("nothing off the list", not msc.unexpected and not senser.unexpected)
    check("mount then unmount bracket the reads",
          senser.mount_calls == [MOUNT_WORK_AREA, UNMOUNT_WORK_AREA])
    # guard refuses writes/dumps even when aimed at a partition
    adj = lambda code, payload, cat=0x1001: struct.pack("<HH", cat, code) + payload   # noqa: E731
    for label, pfunc, data in (
            ("file write 0x4010 to a partition", c.PFUNC_ADJUST, adj(0x4010, b"\x00" + wire("/dev/nflasha1"))),
            ("file delete 0x4012", c.PFUNC_ADJUST, adj(0x4012, b"\x00\xff")),
            ("format 0x4003", c.PFUNC_ADJUST, adj(0x4003, b"\x00")),
            ("MemoryDump 0xff03", 0xFF03, struct.pack("<HH", 0, 0) + b"\x00"),
            ("SET_FILE_PATH to an unlisted path", c.PFUNC_ADJUST, adj(0x400F, b"\x00" + wire("/dev/nflasha2")))):
        try:
            c.classify_service_packet(pfunc, data, RULES)
            check("guard refuses %s" % label, False)
        except c.GuardRefusal:
            check("guard refuses %s" % label, True)
    # partition not readable this way -> recorded, run continues, still unmounts
    session, _m, senser = sim_run({wire(PARTITIONS[0][0]): b""})  # others missing -> status set by sim
    check("missing partition handled, still unmounts",
          senser.mount_calls == [MOUNT_WORK_AREA, UNMOUNT_WORK_AREA])
    print("\n%d failed" % len(failures))
    return not failures


def dry_run():
    files = sim_files()
    session, msc, senser = sim_run(files)
    print("Kit 3 would send, in order (simulated camera):")
    for e in session.events:
        if e["kind"] == "service_out":
            b = bytes.fromhex(e["hex"])
            extra = ""
            if e["name"] == "SET_FILE_PATH":
                extra = ": " + b[5:].decode(errors="replace")
            print("  %s%s" % (e["name"], extra))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    m = p.add_mutually_exclusive_group(required=True)
    m.add_argument("--selftest", action="store_true")
    m.add_argument("--dry-run", action="store_true")
    m.add_argument("--list", action="store_true")
    m.add_argument("--go", action="store_true")
    p.add_argument("--firmware-shown")
    p.add_argument("--first-hardware-run", action="store_true")
    a = p.parse_args()

    if a.selftest:
        sys.exit(0 if selftest() else 1)
    if a.dry_run:
        dry_run()
        return
    if a.list:
        c.use_pmca()
        session = c.Session("list", write=False, test=TEST)
        c.print_pnp(session, "now")
        try:
            msc, senser = s2.libusb_devices()
        except c.StopTest as exc:
            print(exc)
            return
        print("libusb sees %d mass-storage, %d service device(s)." % (len(msc), len(senser)))
        print("Nothing was sent.")
        return
    if (a.firmware_shown or "").strip() != EXPECTED_FIRMWARE:
        raise SystemExit("This kit is for an %s on firmware %s only. Pass --firmware-shown 1.10."
                         % (EXPECTED_MODEL, EXPECTED_FIRMWARE))
    if not a.first_hardware_run:
        raise SystemExit(
            "Read-only partition dump, never run on an A6600 yet. It reads raw /dev/nflashaN via the same "
            "GET_FILE2 path the read-only check proved, and writes nothing. Pass --first-hardware-run to go "
            "ahead. --selftest and --dry-run work without it.")
    with c.Session("dump", test=TEST) as session:
        session.results.update(kit=KIT, firmware_shown_on_camera=a.firmware_shown)
        inner = s2.connect(session)
        try:
            s2.service_session(session, inner, lambda cam: body(session, cam), RULES)
        finally:
            import time
            time.sleep(3)
            c.print_pnp(session, "after the stop request")
        print("No camera file, setting or memory was written. Partition images saved under camera_private.")


if __name__ == "__main__":
    main()
