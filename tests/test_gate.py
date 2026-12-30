"""The gate (2.0.2): one rule for Windows, macOS and Linux, and once more right before
the zip. Every attack of the review of 30 December 2026 on private data is here,
asserting on the bytes of the finished zip. All recordings are made up."""

import json
import os
import struct
import zipfile

import pytest

from chromiq_probe import capture, check, discovery, package, recorders, runner, usb
from chromiq_probe.console import Scripted
from synth import (SERIAL, XFER_INT, DarwinWriter, UsbmonWriter, UsbPcapWriter,
                   config_descriptor)
from test_review_attacks import STAMP, everything, make_zip

VID, PID, KVID, KPID = 0x1234, 0x5678, 0x046D, 0xC31C
EP = [(0x81, 3), (0x02, 2)]
KEYS = [bytes([0, 0, k, 0, 0, 0, 0, 0]) for k in (11, 12, 13, 14)]
WITH_ID = [b"\x01" + k + b"\0" for k in KEYS]
BITMAP = [bytes([1, 0, 0, 0, 1 << i] + [0] * 12) for i in range(4)]
ALL_KEYS = KEYS + WITH_ID + BITMAP
LOC = 0x01300000


def sel(vid=VID, pid=PID, **kw):
    return {"transport": "usb", "name": "Instr",
            "devices": [dict({"vid": vid, "pid": pid, "name": "Instr"}, **kw)]}


def writer(fmt, vid=VID, pid=PID):
    return {"windows": UsbPcapWriter, "linux": UsbmonWriter,
            "macos": lambda: DarwinWriter({5: (vid, pid, LOC)})}[fmt]()


def sel_for(fmt, vid=VID, pid=PID, **kw):
    if fmt == "macos":
        kw["location"] = LOC
    if fmt == "linux":
        kw["addresses"] = [[1, 5]]
    return sel(vid, pid, **kw)


def no_key_in(zp, extra=b""):
    """Not in any record's contents, and nowhere in the texts, also not as hex.
    (The record headers are full of zeros and counters: they are not searched.)"""
    with zipfile.ZipFile(zp) as z:
        for n in z.namelist():
            parts = [z.read(n)]
            if n.endswith(".pcap"):
                cap = capture.read_capture_bytes(parts[0])
                parts = [usb.record_info(cap.linktype, d)[3] for _t, d in cap.records]
            for k in ALL_KEYS:
                for part in parts + [extra]:
                    assert k not in part and k.hex().encode() not in part, (n, k.hex())


SYSTEMS = ["windows", "macos", "linux"]


# ---- M1: nothing of what was held back is written down -------------------------------

def test_m1_held_back_bytes_are_nowhere_in_the_zip_or_the_session(tmp_path):
    w = UsbmonWriter()
    for p in KEYS:
        w.bulk_in(5, 0x81, p, xfer=XFER_INT)
    w.bulk_out(5, 2, SERIAL.encode())
    zp, _m, st = make_zip(tmp_path, [("x", w)], sel(addresses=[[1, 5]], serial=SERIAL))
    blob = everything(zp) + json.dumps(st["blocks"]).encode()
    no_key_in(zp, blob)
    assert SERIAL.encode().hex().encode() not in blob
    assert st["blocks"][0]["check"]["undescribed"][0]["records"] == 5


def test_m1_a_session_of_the_old_version_is_cleaned_when_made_again(tmp_path):
    """2.0.1 wrote the first bytes into session.json and kept what the owner said yes to."""
    sess = tmp_path / f"probe-session-{STAMP}"
    (sess / "kept").mkdir(parents=True)
    w = UsbmonWriter()
    for p in ALL_KEYS:
        w.bulk_in(5, 0x81, p, xfer=XFER_INT)
    w.bulk_out(5, 2, b"UNPROVEN")
    w.save(sess / "kept" / "B1-x.pcap")
    st = {"stamp": STAMP, "selection": sel(addresses=[[1, 5]], allow_undescribed=True),
          "kept_without_description": ["Instr"], "plan": [], "environment": {},
          "blocks": [{"id": "B1", "label": "x", "status": "recorded", "kept": ["B1-x.pcap"],
                      "check": {"undescribed": [{"device": "Instr", "records": 4,
                                                 "examples": [k.hex() for k in KEYS]}]}}]}
    zp = tmp_path / "o.zip"
    man = package.build_zip(st, str(sess), None, str(zp), ids={})
    blob = everything(zp)
    no_key_in(zp)
    assert b"UNPROVEN" not in blob and man["blocks_recorded"] == []
    assert "was not certain" in " ".join(package.gate_lines(man))
    assert sorted(os.listdir(sess)) == ["kept"]            # no temporary file is left


# ---- M2, S1: a keyboard, a mouse, a disk, a hub are never the instrument ----------------

@pytest.mark.parametrize("fmt", SYSTEMS)
@pytest.mark.parametrize("itf", [(3, 1, 1), (3, 1, 2), (3, 0, 1), (8, 6, 0x62), (8, 6, 0x50),
                                 (9, 0, 0)])
def test_m2_a_wrong_choice_keeps_nothing(tmp_path, fmt, itf):
    w = writer(fmt, KVID, KPID)
    w.describe(5, KVID, KPID, EP, iclass=itf[0], sub=itf[1], proto=itf[2])
    for p in ALL_KEYS:
        w.bulk_in(5, 0x81, p, xfer=XFER_INT)
    w.bulk_in(5, 0x81, b"MY-DIARY-PAGE")
    zp, man, st = make_zip(tmp_path, [("x", w)], sel_for(fmt, KVID, KPID))
    blob = everything(zp)
    no_key_in(zp)
    assert b"MY-DIARY-PAGE" not in blob and man["blocks_recorded"] == []
    said = " ".join(package.check_lines(st["blocks"][0]["check"], "usb"))
    assert "LEFT OUT" in said and "If you chose the wrong device" in said      # S7


@pytest.mark.parametrize("fmt", SYSTEMS)
def test_s1_a_keyboard_known_only_by_its_report_description(tmp_path, fmt):
    """Interface (3, 0, 0) says only "HID"; the report description says keyboard."""
    w = writer(fmt, KVID, KPID)
    w.describe(5, KVID, KPID, EP, iclass=3)
    w.control(5, 0x81, 6, value=0x2200, length=9, reply=b"\x05\x01\x09\x06\xa1\x01\x05\x07\xc0")
    dense = b"\x01" + bytes(range(1, 40))
    w.bulk_in(5, 0x81, dense, xfer=XFER_INT)
    zp, _m, _st = make_zip(tmp_path, [("x", w)], sel_for(fmt, KVID, KPID))
    assert dense not in everything(zp)


@pytest.mark.parametrize("fmt", SYSTEMS)
def test_s1_a_shorter_description_never_replaces_a_longer_one(tmp_path, fmt):
    w = writer(fmt, KVID, KPID)
    w.describe(5, KVID, KPID, EP, iclass=3, sub=1, proto=1)
    head = config_descriptor(EP, 3, 1, 1)[:9]
    w.control(5, 0x80, 6, value=0x0200, length=9, reply=head)
    for p in ALL_KEYS:
        w.bulk_in(5, 0x81, p, xfer=XFER_INT)
    w.bulk_in(5, 0x81, b"ANYTHING-ELSE")
    zp, _m, _st = make_zip(tmp_path, [("x", w)], sel_for(fmt, KVID, KPID))
    blob = everything(zp)
    no_key_in(zp)
    assert b"ANYTHING-ELSE" not in blob


@pytest.mark.parametrize("fmt", SYSTEMS)
@pytest.mark.parametrize("iclass", [0xFF, 3])
def test_s1_a_keyboard_that_took_over_the_address(tmp_path, fmt, iclass):
    w = writer(fmt)
    w.describe(5, VID, PID, EP, iclass=iclass)
    w.bulk_out(5, 2, b"HELLO-INSTRUMENT")
    for p in ALL_KEYS:
        w.bulk_in(5, 0x81, p, xfer=XFER_INT)
    zp, _m, _st = make_zip(tmp_path, [("x", w)], sel_for(fmt))
    blob = everything(zp)
    no_key_in(zp)
    assert b"HELLO-INSTRUMENT" in blob


@pytest.mark.parametrize("fmt", SYSTEMS)
def test_only_with_the_complete_description(tmp_path, fmt):
    """Without a word about its interfaces nobody knows what a device is."""
    full = config_descriptor(EP)
    for n, cfg in enumerate((None, full[:9], full[:-3])):
        w = writer(fmt)
        w.describe(5, VID, PID, EP)
        w.records = w.records[:3 if fmt == "windows" else 2]      # the device description only
        if cfg:
            w.control(5, 0x80, 6, value=0x0200, length=len(cfg), reply=cfg)
        w.bulk_out(5, 2, b"UNPROVEN")
        d = tmp_path / str(n)
        d.mkdir()
        zp, man, st = make_zip(d, [("x", w)], sel_for(fmt))
        assert b"UNPROVEN" not in everything(zp) and man["blocks_recorded"] == []
        assert "complete USB description" in " ".join(
            package.check_lines(st["blocks"][0]["check"], "usb"))


def run_takes(tmp_path, takes, selection):
    """Several blocks through the real session code, with its memory."""
    state = {"stamp": STAMP, "selection": selection, "blocks": [], "plan": [],
             "environment": {}, "hide": []}
    s = runner.Session(str(tmp_path), state, str(tmp_path / "private"))
    s.prepare()
    for i, (label, w, addresses) in enumerate(takes, 1):
        if addresses:
            selection["devices"][0]["addresses"] = addresses
        w.save(os.path.join(s.full, f"B{i}.pcap"))
        e = {"id": f"B{i}", "label": label, "status": "recorded", "raw": [f"B{i}.pcap"],
             "kept": [], "stem": f"B{i}-{label}", "started": 1.8e9}
        state["blocks"].append(e)
        runner.check_and_tidy(Scripted([""] * 9), s, {}, e)
    s.save()
    zp = tmp_path / f"SEND-THIS-{STAMP}.zip"
    man = package.build_zip(state, s.dir, None, str(zp), ids={})
    return str(zp), man, state


@pytest.mark.parametrize("fmt", ["macos", "linux"])
def test_a_description_seen_once_holds_for_the_later_blocks(tmp_path, fmt):
    """Linux and macOS describe a device only when it is plugged in."""
    a, b = writer(fmt), writer(fmt)
    a.describe(5, VID, PID, EP)
    a.bulk_out(5, 2, b"FIRST-BLOCK")
    b.bulk_out(5, 2, b"SECOND-BLOCK")
    zp, man, st = run_takes(tmp_path, [("a", a, None), ("b", b, None)], sel_for(fmt))
    blob = everything(zp)
    assert b"FIRST-BLOCK" in blob and b"SECOND-BLOCK" in blob
    assert man["blocks_recorded"] == ["B1", "B2"]
    res = check.check_zip(zp, ids={})
    assert res["problems"] == [] and res["warnings"] == []
    assert b"usb_memory" not in blob


def test_a_description_on_linux_counts_only_at_its_own_address(tmp_path):
    a, b = UsbmonWriter(), UsbmonWriter()
    a.describe(5, VID, PID, EP)
    a.bulk_out(5, 2, b"FIRST-BLOCK")
    b.bulk_out(9, 2, b"SECOND-BLOCK")
    zp, _man, _st = run_takes(tmp_path, [("a", a, [[1, 5]]), ("b", b, [[1, 9]])],
                              sel_for("linux"))
    blob = everything(zp)
    assert b"FIRST-BLOCK" in blob and b"SECOND-BLOCK" not in blob


def test_a_keyboard_seen_at_an_address_is_remembered_for_the_session(tmp_path):
    a, b, c = UsbPcapWriter(), UsbPcapWriter(), UsbPcapWriter()
    a.describe(5, VID, PID, EP)
    a.bulk_out(5, 2, b"BEFORE-THE-KEYBOARD")
    b.describe(5, KVID, KPID, [(0x81, 3)], iclass=3, sub=1, proto=1)
    c.describe(5, VID, PID, EP)
    c.bulk_out(5, 2, b"AFTER-THE-KEYBOARD")
    zp, _man, st = run_takes(tmp_path, [("a", a, None), ("b", b, None), ("c", c, None)], sel())
    blob = everything(zp)
    assert b"BEFORE-THE-KEYBOARD" in blob and b"AFTER-THE-KEYBOARD" not in blob
    assert [1, 5] in st["usb_memory"]["refused"]
    said = " ".join(package.check_lines(dict(st["blocks"][2]["check"], unreadable=[]), "usb"))
    assert "another USB port" in said


@pytest.mark.parametrize("fmt", SYSTEMS)
def test_an_instrument_described_twice_is_kept(tmp_path, fmt):
    """Real recordings hold the head and then the whole description, more than once."""
    w = writer(fmt)
    w.describe(5, VID, PID, EP)
    full = config_descriptor(EP)
    for cfg in (full[:9], full, full[:9]):
        w.control(5, 0x80, 6, value=0x0200, length=len(cfg), reply=cfg)
    w.bulk_out(5, 2, b"MEASURE")
    w.bulk_in(5, 0x81, b"\x05", xfer=XFER_INT)
    zp, _m, st = make_zip(tmp_path, [("x", w)], sel_for(fmt))
    assert b"MEASURE" in everything(zp) and st["blocks"][0]["check"]["dropped"] == {}


# ---- S3: damaged records -------------------------------------------------------------

def test_s3_a_damaged_header_hides_nothing(tmp_path):
    w = UsbPcapWriter()
    w.describe(5, VID, PID, EP)
    w.bulk_out(5, 2, b"GOOD-ONE")
    for hlen in (60000, 35, 28, 20, 0):
        w.bulk_in(5, 0x81, b"QQ" + SERIAL.encode())
        t, d = w.records[-1]
        w.records[-1] = (t, struct.pack("<H", hlen) + d[2:])
    w.bulk_in(5, 0x81, KEYS[0], xfer=XFER_INT)
    t, d = w.records[-1]
    w.records[-1] = (t, struct.pack("<H", 60000) + d[2:])
    w.bulk_out(5, 2, b"X" + SERIAL.encode())
    t, d = w.records[-2]
    w.records[-2] = (t, d[:23] + struct.pack("<I", 1) + d[27:])    # more contents than announced
    zp, _m, st = make_zip(tmp_path, [("x", w)], sel(serial=SERIAL))
    blob = everything(zp)
    assert SERIAL.encode() not in blob and KEYS[0] not in blob and b"GOOD-ONE" in blob
    assert "damaged records" in " ".join(package.check_lines(st["blocks"][0]["check"], "usb"))


@pytest.mark.parametrize("fmt", ["macos", "linux"])
def test_s3_damaged_headers_of_the_other_systems(tmp_path, fmt):
    w = writer(fmt)
    w.describe(5, VID, PID, EP)
    w.bulk_out(5, 2, b"GOOD-ONE")
    w.bulk_in(5, 0x81, b"HIDDEN-ONE")
    t, d = w.records[-1]
    d = bytearray(d)
    if fmt == "macos":
        d[2] = 48                                           # a longer header than there is
    else:
        struct.pack_into("<I", d, 36, 2)                    # 2 bytes announced, 10 there
    w.records[-1] = (t, bytes(d))
    zp, _m, _st = make_zip(tmp_path, [("x", w)], sel_for(fmt))
    blob = everything(zp)
    assert b"GOOD-ONE" in blob and b"HIDDEN-ONE" not in blob


# ---- S4: typed labels and error texts ---------------------------------------------------

def test_s4_a_name_typed_as_a_label_is_cleaned_everywhere(tmp_path):
    w = UsbPcapWriter()
    w.describe(5, VID, PID, EP)
    w.bulk_out(5, 2, b"x")
    zp, _m, _st = make_zip(tmp_path, [("anna-mueller", w)], sel(), hide=["anna"],
                           ids={"user": "mueller"})
    with zipfile.ZipFile(zp) as z:
        for n in z.namelist():
            blob = n.encode() + z.read(n).lower()
            assert b"mueller" not in blob.lower() and b"anna" not in blob, n


def test_s4_an_unreadable_file_does_not_name_its_folder(tmp_path):
    w = UsbPcapWriter()
    w.describe(5, VID, PID, EP)
    w.bulk_out(5, 2, b"x")
    _zp, _m, st = make_zip(tmp_path, [("x", w)], sel())
    sess = tmp_path / f"probe-session-{STAMP}"
    os.remove(sess / "kept" / st["blocks"][0]["kept"][0])
    zp = tmp_path / "again.zip"
    man = package.build_zip(st, str(sess), None, str(zp), ids={})
    assert str(tmp_path).encode() not in everything(zp)
    assert "could not be read" in man["recordings"][0]["problem"]


def test_l5_a_user_name_with_an_apostrophe():
    from chromiq_probe import privacy
    t = privacy.scrub_text("at C:\\Users\\Sean O'Brien\\x and 'C:\\Users\\Joe' is there",
                           privacy.Mapper(), ids={})
    assert "Brien" not in t and "Joe" not in t and t.endswith("' is there")


# ---- S5, S6: files on this computer ----------------------------------------------------

def test_s5_the_clean_up_never_follows_a_link(tmp_path):
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "important.txt").write_text("x")
    raw = tmp_path / "root" / "raw"
    raw.mkdir(parents=True)
    os.symlink(victim, raw / "20260101-000000")
    runner.tidy_leftovers(Scripted([]), str(tmp_path / "root"))
    assert (victim / "important.txt").exists()
    os.symlink(tmp_path / "root", tmp_path / "root2")
    assert recorders.is_link(str(tmp_path / "root2"))


def test_s6_what_a_failed_recorder_began_is_deleted_at_once(tmp_path):
    prog = tmp_path / "rec.py"
    prog.write_text("import sys, time\np = sys.argv[sys.argv.index('-o') + 1]\n"
                    "open(p, 'wb').write(b'KEYSTROKES')\n"
                    "if '2' in sys.argv[sys.argv.index('-d') + 1]: sys.exit(0)\n"
                    "time.sleep(60)\n")
    out = tmp_path / "raw"
    out.mkdir()
    r = recorders.UsbPcapRecorder(str(prog), ["U1", "U2"], str(out))
    r.startup_wait = 0.5
    assert r.start("b") == ["U1"]
    try:
        assert [f for f in os.listdir(out) if f.endswith(".pcap")] == ["b-U1-full.pcap"]
    finally:
        r.stop()


# ---- S2, S8: serial numbers --------------------------------------------------------------

@pytest.mark.parametrize("listed, real", [("AB12CD34", "ab12cd34"), ("AB_1234", "AB 1234")])
def test_s8_windows_writes_the_serial_differently(tmp_path, listed, real):
    w = UsbPcapWriter()
    w.describe(5, VID, PID, EP, serial=real)
    w.bulk_out(5, 2, b"MEASURE sn=" + real.encode())
    w.describe(6, VID, PID, EP, serial="ANOTHER1")
    w.bulk_out(6, 2, b"NOT-MINE")
    zp, _m, _st = make_zip(tmp_path, [("x", w)], sel(serial=listed))
    blob = everything(zp)
    assert b"MEASURE sn=" in blob and b"NOT-MINE" not in blob
    assert real.encode() not in blob and listed.encode() not in blob


def test_s2_the_manifest_does_not_promise_too_much(tmp_path):
    w = UsbPcapWriter()
    w.describe(5, VID, PID, EP)
    w.bulk_in(5, 0x81, b"\x01SN7Q4X9")
    w.bulk_in(5, 0x81, b"\x02Z2K")
    _zp, man, _st = make_zip(tmp_path, [("x", w)], sel(serial=SERIAL))
    assert "may still hold it" in man["instrument_serial"]


# ---- address 255 and the device list of Windows (found while preparing 2.0.2) -------------

def test_nothing_is_kept_at_the_unknown_address_255(tmp_path):
    w = UsbPcapWriter()
    w.describe(255, VID, PID, EP)
    w.bulk_out(255, 2, b"SECRETDISK-CONTENT")
    zp, _m, st = make_zip(tmp_path, [("x", w)], sel())
    assert b"SECRETDISK" not in everything(zp)
    assert "leave it plugged in now" in " ".join(
        package.check_lines(st["blocks"][0]["check"], "usb"))


def test_windows_list_knows_a_keyboard():
    devs = discovery.parse_windows_pnp(
        "USB\\VID_046D&PID_C31C\\5&1|USB Composite Device|x|USB\\COMPOSITE\n"
        "USB\\VID_046D&PID_C31C&MI_00\\6&2|USB Input Device|x|"
        "USB\\Class_03&SubClass_01&Prot_01")
    from chromiq_probe import known
    assert [known.is_unsuitable(d.interfaces) for d in devs] == ["it is a keyboard or a mouse"]


def test_the_zip_holds_only_named_parts_of_the_session(tmp_path):
    w = UsbPcapWriter()
    w.describe(5, VID, PID, EP)
    w.bulk_out(5, 2, b"x")
    _zp, _m, st = make_zip(tmp_path, [("x", w)], sel())
    st["something_new"] = st["blocks"][0]["something_new"] = "RAW-BYTES"
    st["blocks"][0]["check"]["something_new"] = "RAW-BYTES"
    zp = tmp_path / "again.zip"
    package.build_zip(st, str(tmp_path / f"probe-session-{STAMP}"), None, str(zp), ids={})
    assert b"RAW-BYTES" not in everything(zp)


def test_check_runs_the_same_gate(tmp_path):
    w = UsbPcapWriter()
    w.describe(5, VID, PID, EP)
    w.bulk_out(5, 2, b"x")
    zp, _m, _st = make_zip(tmp_path, [("x", w)], sel())
    assert check.check_zip(zp, ids={})["problems"] == []
    w.describe(5, KVID, KPID, [(0x81, 3)], iclass=3, sub=1, proto=1)
    bad = tmp_path / "bad.zip"
    with zipfile.ZipFile(zp) as src, zipfile.ZipFile(bad, "w") as dst:
        for n in src.namelist():
            dst.writestr(n, w.pcap() if n.endswith(".pcap") else src.read(n))
    assert check.check_zip(str(bad), ids={})["problems"]


# ---- after the second look -----------------------------------------------------------------

def test_the_replug_is_asked_before_enter_with_the_reason(tmp_path):
    from test_session_flow import ANSWERS_USB, make_env
    from chromiq_probe import cli
    inst = discovery.UsbDevice(VID, PID, "Spectro One", "Maker", address=(1, 3),
                               port_path="1-2")

    def rec(stem):
        w = UsbmonWriter()
        w.describe(3, VID, PID, EP)
        w.bulk_out(3, 2, b"MEASURE")
        return w
    ui = Scripted(list(ANSWERS_USB))
    cli.main(["--type", "handheld", "--short", "--folder", str(tmp_path), "--no-pause"],
             ui=ui, env=make_env(make=rec, devices=[[], [inst]]))
    t = ui.text()
    ask = t.index("FIRST, so that the recording can identify your instrument")
    assert ask < t.index("nothing of this instrument can be kept") \
        < t.index("Press Enter to start recording") < t.index("RECORDING. Unplug")
    assert t.count("FIRST, so that the recording") == 1     # it worked: not asked again


def test_a_small_message_is_named_by_place_and_length_only(tmp_path):
    """Also from the instrument's own endpoint: a keyboard that took over the address
    would send on the same one, so the endpoint proves nothing."""
    munki = struct.pack("<II", 1, 0x00010001)               # event, time
    w = UsbPcapWriter()
    w.describe(5, VID, PID, [(0x83, 3), (0x02, 2)])
    w.bulk_out(5, 2, b"MEASURE")
    for p in (munki, munki, KEYS[0], BITMAP[0]):
        w.bulk_in(5, 0x83, p, xfer=XFER_INT)
    zp, man, _st = make_zip(tmp_path, [("x", w)], sel())
    want = {"endpoint 0x83, 8 bytes": 3, "endpoint 0x83, 17 bytes": 1}
    assert man["recordings"][0]["small_messages_left_out"] == want
    no_key_in(zp)
    with zipfile.ZipFile(zp) as z:
        assert "3 x endpoint 0x83, 8 bytes" in z.read("MANIFEST.txt").decode()
        for n in z.namelist():
            assert munki not in z.read(n) and munki.hex().encode() not in z.read(n)


def test_one_dead_hub_does_not_end_the_recording_of_the_others(tmp_path):
    prog = tmp_path / "rec.py"
    prog.write_text("import sys, time\n"
                    "if '1' in sys.argv[sys.argv.index('-d') + 1]: sys.exit(0)\n"
                    "time.sleep(60)\n")
    r = recorders.UsbPcapRecorder(str(prog), ["U1", "U2"], str(tmp_path))
    r.startup_wait = 0.5
    try:
        assert r.start("b") == ["U2"] and r.alive()
    finally:
        r.stop()
