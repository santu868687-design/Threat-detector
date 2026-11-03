"""Keep this Windows machine/display awake for at most 12h; no power-plan changes.

Create instance/stop-awake to stop early. The execution state is released on exit.
"""

import ctypes
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

root = Path(__file__).resolve().parents[1]
runtime = root / "instance"
runtime.mkdir(exist_ok=True)
(runtime / "awake.pid").write_text(str(os.getpid()))
end = time.monotonic() + 12 * 3600
kernel = ctypes.WinDLL("kernel32", use_last_error=True)
kernel.SetThreadExecutionState.argtypes = [ctypes.c_uint32]
kernel.SetThreadExecutionState.restype = ctypes.c_uint32


def record(active, error=0):
    temporary = runtime / "awake-status.tmp"
    temporary.write_text(
        json.dumps(
            {
                "pid": os.getpid(),
                "active": active,
                "checked_at": datetime.now(timezone.utc).isoformat(),
                "error": error,
            }
        ),
        encoding="utf-8",
    )
    temporary.replace(runtime / "awake-status.json")


try:
    while time.monotonic() < end and not (runtime / "stop-awake").exists():
        accepted = kernel.SetThreadExecutionState(0x80000003)
        record(bool(accepted), 0 if accepted else ctypes.get_last_error())
        if not accepted:
            raise ctypes.WinError(ctypes.get_last_error())
        time.sleep(20)
finally:
    kernel.SetThreadExecutionState(0x80000000)
    record(False)
    (runtime / "awake.pid").unlink(missing_ok=True)
