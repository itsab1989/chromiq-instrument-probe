import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import atexit  # noqa: E402
import shutil  # noqa: E402
import tempfile  # noqa: E402

import pytest  # noqa: E402

# The tool cleans up its private folder (~/.chromiq-probe) at every start. During the
# tests that folder, and the home folder itself, are throw-away folders: no test may
# read, change or clean the real one. Set here already, for code that runs on import.
REAL_HOME = os.path.expanduser("~")
_THROW_AWAY = tempfile.mkdtemp(prefix="probe-test-home-")
atexit.register(shutil.rmtree, _THROW_AWAY, True)


def _elsewhere(setenv):
    for name in ("HOME", "USERPROFILE", "LOCALAPPDATA"):
        setenv(name, _THROW_AWAY)
    setenv("CHROMIQ_PROBE_HOME", os.path.join(_THROW_AWAY, "private"))


_elsewhere(os.environ.__setitem__)
os.makedirs(os.environ["CHROMIQ_PROBE_HOME"], exist_ok=True)


@pytest.fixture(autouse=True)
def private_folder_elsewhere(monkeypatch):
    """Again for every test, whatever the one before did to the environment."""
    _elsewhere(monkeypatch.setenv)
