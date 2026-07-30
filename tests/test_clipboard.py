from unittest.mock import patch

from hackdev_vault.clipboard import schedule_clipboard_clear


def test_schedule_clipboard_clear_clears_if_unchanged():
    with patch("hackdev_vault.clipboard.pyperclip") as mock_clip:
        mock_clip.paste.return_value = "secret123"
        thread = schedule_clipboard_clear("secret123", delay_seconds=0.05)
        thread.join(timeout=2)
        mock_clip.copy.assert_called_with("")


def test_schedule_clipboard_clear_does_not_clear_if_changed():
    with patch("hackdev_vault.clipboard.pyperclip") as mock_clip:
        mock_clip.paste.return_value = "something-else-the-user-copied"
        thread = schedule_clipboard_clear("secret123", delay_seconds=0.05)
        thread.join(timeout=2)
        mock_clip.copy.assert_not_called()
