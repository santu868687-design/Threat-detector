"""Keep this Windows machine/display awake for at most 12h; no power-plan changes.

Create instance/stop-awake to stop early. The execution state is released on exit.
"""

import ctypes
import os
import time
from pathlib import Path

root = Path(__file__).resolve().parents[1]
runtime = root / "instance"
runtime.mkdir(exist_ok=True)
(runtime / "awake.pid").write_text(str(os.getpid()))
end = time.monotonic() + 12 * 3600
try:
    while time.monotonic() < end and not (runtime / "stop-awake").exists():
        ctypes.windll.kernel32.SetThreadExecutionState(0x80000003)
        time.sleep(20)
finally:
    ctypes.windll.kernel32.SetThreadExecutionState(0x80000000)
    (runtime / "awake.pid").unlink(missing_ok=True)
