"""What the X-Rite recording tool learned on real Windows computers, now in this
tool too. Every recording and every program here is made up."""

import json
import os
import zipfile

import pytest

from chromiq_probe import analyze, capture, cli, discovery, known, package, recorders, runner, usb
from chromiq_probe.console import Scripted
from synth import XFER_INT, UsbPcapWriter
from test_session_flow import ANSWERS_USB, make_env, the_zip
from test_usb_filter import EPS, INSTR, PID, TYPED, VID, build

FAKE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fake_recorder.py")
SEL = {"transport": "usb", "devices": [{"vid": VID, "pid": PID, "name": "Spectro One",
                                         "system_name": "Spectro One"}]}


def usbpcap(tmp_path):
    r = recorders.UsbPcapRecorder(FAKE, recorders.usbpcap_interfaces(FAKE), str(tmp_path),
                                  hubs=lambda: recorders.usbpcap_hubs(FAKE))
    r.startup_wait = 0.5
    return r


# ---- the right USB hub --------------------------------------------------------

def test_only_the_instruments_hub_is_recorded(tmp_path):
    r = usbpcap(tmp_path)
    r.before_block(SEL)
    assert r.interfaces == [r"\\.\USBPcap2"]


@pytest.mark.parametrize("case", ["replug", "after an empty block", "generic name", "no name"])
def test_all_hubs_when_the_hub_is_not_certain(tmp_path, case):
    r = usbpcap(tmp_path)
    sel = json.loads(json.dumps(SEL))
    if case == "generic name":
        sel["devices"][0]["system_name"] = "USB Composite Device"
    if case == "no name":
        del sel["devices"][0]["system_name"]
    r.record_all = case == "after an empty block"
    r.before_block(sel, moves=case == "replug")
    assert len(r.interfaces) == 3, case


def test_one_dead_hub_does_not_end_the_recording_of_the_others(tmp_path):
    """Until now one hub that could not be opened made the watchdog say THE
    RECORDER STOPPED, and every block was marked as failed."""
    r = usbpcap(tmp_path)
    r.before_block(SEL, moves=True)
    live = r.start("S01-connect")
    try:
        assert live == [r"\\.\USBPcap1", r"\\.\USBPcap2"], r.diag_text()
        assert r.alive() is True
        assert "Couldn't open device - 5" in r.diag_text()
        assert "ends with 0 even when it fails" in r.diag_text()
    finally:
        files = r.stop()
    assert len(files) == 2


def test_a_failed_start_is_explained():
    assert "Restart Windows once" in recorders.failure_words("Couldn't open device - 2")
    assert "Wireshark" in recorders.failure_words("Couldn't open device - 5")
    words = recorders.failure_words("Thread started with invalid write handle!")
    assert "could not create its recording file" in words and "do not switch any" in words
    assert recorders.failure_words("something else") == ""


# ---- readiness ----------------------------------------------------------------

@pytest.mark.parametrize("extra", [{"usbpcap_hubs": []},
                                   {"usbpcap_service": {"installed": False, "running": False}}])
def test_installed_but_not_restarted_is_said_before_any_question(extra):
    r = recorders.readiness("usb", "Windows", "AMD64", dict({"usbpcap": "x", "admin": True},
                                                            **extra))
    assert r["can"] is False and "not working yet" in r["lines"][0]
    assert "Restart" in r["options"][0]


def test_without_admin_rights_an_empty_hub_list_proves_nothing():
    r = recorders.readiness("usb", "Windows", "AMD64",
                            {"usbpcap": "x", "admin": False, "usbpcap_hubs": []})
    assert r["can"] and r["admin"]


def test_a_missing_usbpcap_is_explained_honestly():
    r = recorders.readiness("usb", "Windows", "AMD64", {"usbpcap": None})
    text = " ".join(r["options"])
    assert "Install Wireshark" in text and "blue screen" in text and "remove it" in text
    assert "do not switch any protection off" in text
    assert "a few have reported" in text and "from 2020" in text and "restore point" in text
    assert "no other" not in text


def test_sc_query_in_two_languages():
    en = "SERVICE_NAME: USBPcap\n  TYPE : 1  KERNEL_DRIVER\n  STATE : 4  RUNNING\n"
    de = "SERVICE_NAME: USBPcap\n  TYP : 1  KERNEL_DRIVER\n  STATUS : 1  STOPPED\n"
    assert recorders.parse_sc_query(en) == {"installed": True, "running": True}
    assert recorders.parse_sc_query(de) == {"installed": True, "running": False}
    assert recorders.parse_sc_query("[SC] OpenService FAILED 1060:")["installed"] is False


# ---- finding the instrument -----------------------------------------------------

PNP = "\n".join([
    r"USB\VID_1234&PID_5678\7&1&0&4|Spectro One|Maker|USB\COMPAT_VID_1234&Class_FF;"
    r"USB\Class_FF&SubClass_00&Prot_00",
    r"USB\VID_046D&PID_C31C\7&1&0&5|USB Composite Device|Logi|USB\COMPOSITE",
    r"USB\VID_046D&PID_C31C&MI_00\8&1&0&0|USB Input Device|Logi|"
    r"USB\Class_03&SubClass_01&Prot_01"])


def test_windows_knows_a_keyboard_and_refuses_it():
    devs = discovery.parse_windows_pnp(PNP)
    assert [d.ids for d in devs] == ["1234:5678", "046d:c31c"]
    assert devs[0].interfaces == [(255, 0, 0)]
    assert devs[0].selection()["system_name"] == "Spectro One"
    assert known.is_unsuitable(devs[1].interfaces) == "it is a keyboard or a mouse"
    assert "UTF8" in discovery._PS_USB


@pytest.mark.parametrize("stack, want", [
    (r"\Driver\Maker,\Driver\USBPcap,\Driver\ACPI,\Driver\USBHUB3", "yes"),
    (r"\Driver\Maker,\Driver\ACPI,\Driver\USBHUB3", "no"),
    ("", "unknown"), (r"\Driver\Maker", "unknown")])
def test_is_the_recorder_attached(stack, want):
    assert discovery.parse_stacks(f"STACK|OK|{stack}\nnoise") == [want]


def test_an_unknown_number_promises_nothing():
    text = known.verdict(0x0765, 0x00FE)              # a number nobody has written down
    assert text
    assert "support" not in text


# ---- the guided session ----------------------------------------------------------

def test_the_whole_patch_and_row_session(tmp_path):
    env = make_env()
    states = ["no", "yes"]
    env.recorder_state = lambda sel: states.pop(0)
    answers = ["", "", "1", "", ""]                      # unplug, plug, choose, serial, replug
    for note in ("", "", "x", "x", "x", "", "", "file"):
        answers += ["", "e"] + ([note] if note else []) + [""]
    ui = Scripted(answers)
    code = cli.main(["--type", "patchrow", "--folder", str(tmp_path), "--no-pause"],
                    ui=ui, env=env)
    assert code == 0, ui.text()
    assert "NOT ATTACHED" in ui.text() and "now it is attached" in ui.text()
    assert "How is it connected" not in ui.text() and "short set" not in ui.text()
    with zipfile.ZipFile(the_zip(tmp_path)) as z:
        m = json.loads(z.read("manifest.json"))
        assert len(m["blocks_recorded"]) == 8 and not m["essential_missing"]
        assert json.loads(z.read("session.json"))["recorder_attached"] == "yes"


def test_a_recorder_that_stays_away_stops_the_session(tmp_path):
    env = make_env()
    env.recorder_state = lambda sel: "no"
    ui = Scripted(["", "", "1", "", "", "", ""])
    assert cli.main(["--type", "trial", "--folder", str(tmp_path), "--no-pause"],
                    ui=ui, env=env) == 4
    assert "restart Windows" in ui.text()
    assert not env.recorders


def test_the_first_empty_block_is_noticed_at_once(tmp_path):
    def silent(stem):
        w = UsbPcapWriter()
        w.describe(INSTR, VID, PID, EPS)
        if stem.endswith("-2"):
            w.bulk_out(INSTR, 0x02, b"NOW-IT-TALKS")
        return w
    env = make_env(make=silent)
    env.environment = lambda: {"system": "Windows"}
    ui = Scripted(["", "", "1", "",
                   "", "e", "",                          # empty: record again (default yes)
                   "", "e", "", "", "q"])
    cli.main(["--type", "trial", "--folder", str(tmp_path), "--no-pause"], ui=ui, env=env)
    text = ui.text()
    assert text.count("NOTHING OF THE CONVERSATION WAS HEARD YET") == 1
    assert "plug it into the same port again" in text
    assert "GOOD: kept" in text


def test_admin_is_offered_once_and_keeps_the_choice(tmp_path):
    env = make_env()
    env.readiness = lambda t: {"can": True, "kind": "usbpcap", "lines": [], "options": [],
                               "admin": "needs administrator rights"}
    asked = []
    env.relaunch = lambda options: asked.append(options) or True
    ui = Scripted([""])
    args = ["--type", "trial", "--folder", str(tmp_path), "--no-pause"]
    assert cli.main(args, ui=ui, env=env) == 2
    assert asked == [["--relaunched", "--type", "trial", "--folder", str(tmp_path)]]
    assert "A new window opens" in ui.text()
    ui = Scripted([])
    assert cli.main(args + ["--relaunched"], ui=ui, env=env) == 2
    assert len(asked) == 1


def test_relaunch_goes_through_windows_own_question():
    calls = []
    ok = recorders.relaunch_as_admin(["--type", "trial"], command=lambda o: ("p", "a b", "f"),
                                     launch=lambda *a: calls.append(a) or True)
    assert ok is True and calls == [("p", "a b", "runas", "f")]
    assert recorders.relaunch_as_admin([], command=lambda o: None) is None
    # from the source, a Python outside Program Files is never started as administrator
    assert recorders.relaunch_command(["--type", "trial"]) is None


# ---- names Windows cannot pass on ---------------------------------------------------

def test_a_user_name_in_another_script(monkeypatch):
    monkeypatch.setenv("ProgramData", "/pd")
    root = recorders.windows_private_root(
        "/Users/\u041c\u0438\u0440\u0430", lambda p: recorders.usbpcap_can_write(p, "cp1252"))
    assert root.startswith("/pd") and root.isascii()
    plain = recorders.windows_private_root("/Users/mira",
                                           lambda p: recorders.usbpcap_can_write(p, "cp1252"))
    assert plain == os.path.join("/Users/mira", "ChromIQ-probe")


def test_the_shared_folder_is_never_somebody_elses(tmp_path, monkeypatch):
    """C:\\ProgramData is open to every user: a predictable name could be made in advance."""
    shared, a, b = tmp_path / "pd", tmp_path / "a" / "Local", tmp_path / "b" / "Local"
    for d in (shared, a, b):
        d.mkdir(parents=True)
    monkeypatch.setenv("ProgramData", str(shared))

    def folder(base, restrict=lambda p: True):
        path = recorders.windows_private_root(str(base), lambda p: False)
        return recorders.own_programdata_folder(path, str(base), restrict)
    one = folder(a)
    assert os.path.isdir(one) and folder(a) == one and folder(b) != one
    victim = tmp_path / "victim"
    victim.mkdir()
    os.rmdir(one)
    os.symlink(victim, one)                                 # replaced by a link: never used
    assert folder(a) not in (one, str(victim))
    with pytest.raises(OSError):
        folder(tmp_path / "c", lambda p: False)


def test_a_resumed_session_offers_the_restart_too(tmp_path):
    env = make_env()
    ui = Scripted(list(ANSWERS_USB))
    cli.main(["--type", "handheld", "--short", "--folder", str(tmp_path), "--no-pause"], ui=ui, env=env)
    folder = [f for f in os.listdir(tmp_path) if f.startswith("probe-session-")]
    assert folder, ui.text()
    env.readiness = lambda t: {"can": True, "kind": "usbpcap", "lines": [], "options": [],
                               "admin": "needs administrator rights"}
    asked = []
    env.relaunch = lambda options: asked.append(options) or True
    path = os.path.join(str(tmp_path), folder[0])
    assert cli.main(["--resume", path, "--no-pause"], ui=Scripted([""]), env=env) == 2
    assert asked and asked[0][:3] == ["--relaunched", "--resume", path]


def test_names_with_umlauts_from_usbpcap():
    assert recorders._ansi("Messger\u00e4t".encode()) == "Messger\u00e4t"
    assert "PSHOME" in discovery.PS_PREFIX


def test_the_users_full_name_is_tried_first(tmp_path, monkeypatch):
    monkeypatch.setenv("USERNAME", "mira")
    monkeypatch.setenv("USERDOMAIN", "MIRA")
    fake = tmp_path / "icacls.exe"
    fake.write_text("")
    calls = []

    class Done:
        returncode = 0
    assert recorders.restrict_to_user(str(tmp_path), windows=True, icacls=str(fake),
                                      run=lambda cmd, **k: calls.append(cmd) or Done())
    assert calls[0][4] == "MIRA\\mira:(OI)(CI)F" and len(calls) == 1


# ---- what is kept -------------------------------------------------------------------

def res_of(w, tmp_path, sel=SEL):
    return package.process_take([w.save(tmp_path / "x.pcap")], sel, str(tmp_path / "kept"), "x")


def test_nothing_is_kept_at_the_unknown_address_255(tmp_path):
    w = UsbPcapWriter()
    w.describe(255, VID, PID, EPS)
    w.bulk_in(255, 0x81, b"WHOSE-IS-THIS")
    c = res_of(w, tmp_path)
    assert c["kept"] == 0 and not c["kept_files"]
    assert "leave it plugged in now" in " ".join(package.check_lines(c, "usb"))


def test_traffic_under_a_hubs_address_is_a_clue_but_never_kept(tmp_path):
    w = UsbPcapWriter()
    w.describe(1, 0x05E3, 0x0610, [(0x81, 3)], iclass=9, serial="")
    w.describe(INSTR, VID, PID, EPS)
    w.bulk_out(1, 0x02, b"STALE-ADDRESS")
    w.bulk_in(1, 0x81, b"\x04", xfer=XFER_INT)            # the hub's own status
    c = res_of(w, tmp_path)
    assert c["only_descriptions"] and c["under_hub_address"] == 1
    assert "address of a USB hub" in " ".join(package.check_lines(c, "usb"))
    blob = open(tmp_path / "kept" / c["kept_files"][0], "rb").read()
    assert b"STALE-ADDRESS" not in blob


def test_a_keyboard_chosen_by_mistake_is_never_kept(tmp_path):
    w = build(UsbPcapWriter())
    c = res_of(w, tmp_path, {"transport": "usb", "devices": [
        {"vid": 0x046D, "pid": 0xC31C, "name": "wrong choice"}]})
    for name in c["kept_files"]:
        assert TYPED not in open(tmp_path / "kept" / name, "rb").read()
    assert usb.CHOSEN_IS_KEYBOARD in c["dropped"]


# ---- the analysis ---------------------------------------------------------------------

def test_a_numbered_protocol_is_recognised(tmp_path):
    """Requests <number><command><length>..., answers <number><length>...: the form a
    public note describes for one older instrument. All bytes are invented."""
    w = UsbPcapWriter()
    w.describe(INSTR, VID, PID, EPS)
    for i in range(20):
        n = (i + 0x78) % 0x80
        body = b"\x55" * (i % 3)
        w.bulk_out(INSTR, 0x02, bytes([n, 0x21, 3 + len(body)]) + body)
        w.bulk_in(INSTR, 0x81, bytes([n, 3 + len(body), 0]) + body)
    a = analyze.analyze_capture(capture.read_capture_bytes(w.pcap()))
    ch = {c["dir"]: c for c in a["channels"]}
    assert ch["out"]["counter"] and ch["out"]["length_byte"] == 2
    assert ch["in"]["counter"] and ch["in"]["length_byte"] == 1
    assert len([f for f in a["forms"] if f["dir"] == "out" and not f["setup"]]) == 3
    assert "the first byte counts the messages; byte 2 holds the length" in \
        analyze.render("x", a)


def test_the_menu_offers_the_trial_first():
    assert [k for k, _t in runner.TYPES][:2] == ["trial", "patchrow"]
