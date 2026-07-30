"""
Clipboard integration for `get --copy`: copy a value to the clipboard and
optionally clear it again after N seconds via a background thread. If no
clipboard mechanism is available in the current environment, fails
gracefully with a clear message rather than crashing.
"""

from __future__ import annotations

import logging
import threading
import time

LOG = logging.getLogger("hackdev_vault.clipboard")

try:
    import pyperclip
    _PYPERCLIP_AVAILABLE = True
except ImportError:
    pyperclip = None  # type: ignore[assignment]
    _PYPERCLIP_AVAILABLE = False


class ClipboardError(Exception):
    pass


def copy_to_clipboard(value: str) -> None:
    """Copy `value` to the system clipboard. Raises ClipboardError with a
    clear message if no clipboard mechanism is available."""
    if not _PYPERCLIP_AVAILABLE:
        raise ClipboardError(
            "Clipboard support requires the 'pyperclip' package (pip install pyperclip), "
            "and a working clipboard mechanism (e.g. xclip/xsel on Linux)."
        )
    try:
        pyperclip.copy(value)
    except Exception as exc:  # noqa: BLE001 - pyperclip raises various backend-specific errors
        raise ClipboardError(f"Could not access the system clipboard: {exc}") from exc


def schedule_clipboard_clear(expected_value: str, delay_seconds: float) -> threading.Thread:
    """Start a background thread that clears the clipboard after `delay_seconds`,
    but only if the clipboard still contains `expected_value` (so we don't
    stomp on something the user copied in the meantime). Returns the thread
    (already started) so callers/tests can join() it deterministically."""

    def _clear() -> None:
        time.sleep(delay_seconds)
        try:
            if pyperclip.paste() == expected_value:
                pyperclip.copy("")
                LOG.debug("Clipboard cleared after %.1fs", delay_seconds)
        except Exception as exc:  # noqa: BLE001 - best-effort cleanup only
            LOG.debug("Could not clear clipboard: %s", exc)

    thread = threading.Thread(target=_clear, daemon=True)
    thread.start()
    return thread
