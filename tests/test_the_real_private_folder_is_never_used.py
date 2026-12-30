"""The tool deletes leftovers in its private folder at every start. A run of the tests
must never do that to the real folder of the person who runs them."""

import os
import sys

from chromiq_probe import cli, recorders, runner
from chromiq_probe.console import Scripted
from conftest import REAL_HOME


def seen(folder):
    """Every name in it with its date (looking only)."""
    return sorted((os.path.join(d, n), os.lstat(os.path.join(d, n)).st_mtime_ns)
                  for d, dirs, files in os.walk(folder) for n in dirs + files)


def test_a_start_cleans_the_throw_away_folder_and_not_the_real_one(tmp_path, monkeypatch):
    # even a test that forgets the variable ends in the throw-away home folder
    monkeypatch.delenv("CHROMIQ_PROBE_HOME")
    home = os.path.expanduser("~")
    assert os.path.realpath(home) != os.path.realpath(REAL_HOME)       # before anything runs
    folder = recorders.private_root()
    assert os.path.realpath(folder).startswith(os.path.realpath(home) + os.sep)
    real = [os.path.join(REAL_HOME, ".chromiq-probe")]
    if os.name == "nt":
        real = [os.path.join(REAL_HOME, "AppData", "Local", "ChromIQ-probe")]
    before = [seen(r) for r in real]
    old = os.path.join(folder, "raw", "20260101-000000")
    os.makedirs(old)
    with open(os.path.join(old, "left-full.pcap"), "wb") as fh:
        fh.write(b"x")
    env = runner.Env()                                     # the tool's own, nothing replaced
    env.readiness = lambda t: {"can": False, "kind": None, "lines": [], "options": [],
                               "admin": ""}
    assert cli.main(["--type", "network", "--folder", str(tmp_path), "--no-pause"],
                    ui=Scripted(["", ""]), env=env) == 2
    assert not os.path.exists(old)                         # the clean-up did run, here
    assert [seen(r) for r in real] == before


def test_every_test_gets_the_other_folder():
    assert not os.path.realpath(os.environ["CHROMIQ_PROBE_HOME"]).startswith(
        os.path.realpath(os.path.join(REAL_HOME, ".chromiq-probe")))
    assert recorders.private_root() == os.environ["CHROMIQ_PROBE_HOME"]
    assert "chromiq_probe" in sys.modules
