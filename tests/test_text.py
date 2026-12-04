from __future__ import annotations

import pytest

from vigil.text import short, shorten_paths


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (r"C:\Windows\System32\cmd.exe", r"…\System32\cmd.exe"),
        (r"D:\m.exe", r"D:\m.exe"),  # short paths are left alone
        (r"\\VBOXSVR\HTools\voice_mail.msg.exe", r"…\HTools\voice_mail.msg.exe"),  # UNC
        (
            r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run\Evil = C:\U\a\evil.exe",
            r"…\Run\Evil = …\a\evil.exe",
        ),
        ("no paths here", "no paths here"),
    ],
)
def test_shorten_paths(text, expected):
    assert shorten_paths(text) == expected


def test_short_flattens_and_cuts():
    text = "function Memory($path)\r\n{\r\n\t$Process = Get-Process lsass\r\n" + "x" * 200
    result = short(text, 40)
    assert len(result) == 40
    assert result.endswith("…")
    assert "\n" not in result and "  " not in result
