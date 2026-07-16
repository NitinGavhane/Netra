"""Tests for TargetManager."""

from scanner.core.target_manager import TargetManager


def test_single_valid_url():
    assert TargetManager("https://example.com").get_targets() == ["https://example.com"]


def test_rejects_invalid_url():
    assert TargetManager("not-a-url").get_targets() == []
    assert TargetManager("ftp://example.com").get_targets() == []


def test_reads_targets_from_file(tmp_path):
    f = tmp_path / "targets.txt"
    f.write_text(
        "\n".join(
            [
                "# a comment",
                "https://a.example.com",
                "",
                "http://b.example.com/path?x=1",
                "garbage-line",
            ]
        ),
        encoding="utf-8",
    )
    targets = TargetManager(str(f)).get_targets()
    assert targets == ["https://a.example.com", "http://b.example.com/path?x=1"]
