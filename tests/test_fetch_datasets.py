"""Unit tests for the public dataset fetcher (scripts/fetch_datasets.py)."""

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR / "scripts"))

import fetch_datasets  # noqa: E402


class _FakeHTTPResponse:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload

    def read(self) -> bytes:
        return self._payload

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None


class TestFetchDatasets(unittest.TestCase):
    def test_datasets_dict_has_required_keys_and_metadata(self) -> None:
        required = {"loghub-openssh", "loghub-linux", "loghub-windows", "loghub-apache"}
        self.assertTrue(required.issubset(set(fetch_datasets.DATASETS.keys())))
        for name in required:
            meta = fetch_datasets.DATASETS[name]
            self.assertTrue(meta.get("filename"), f"{name} missing filename")
            self.assertTrue(meta.get("url", "").startswith("https://"), f"{name} invalid url")
            self.assertTrue(meta.get("license"), f"{name} missing license")

    def test_download_dataset_saves_under_datasets_raw_and_reports_line_count(self) -> None:
        fake_payload = b"line one\nline two\nline three\n"
        with tempfile.TemporaryDirectory() as tmpdir:
            fake_base = Path(tmpdir)
            fake_raw = fake_base / "datasets" / "raw"

            with (
                patch.object(fetch_datasets, "BASE_DIR", fake_base),
                patch.object(fetch_datasets, "RAW_DIR", fake_raw),
                patch.object(fetch_datasets.urllib.request, "urlopen", return_value=_FakeHTTPResponse(fake_payload)),
            ):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    dest = fetch_datasets.download_dataset("loghub-openssh", force=True)

            self.assertEqual(dest, fake_raw / "OpenSSH_2k.log")
            self.assertTrue(dest.exists())
            self.assertEqual(dest.read_bytes(), fake_payload)
            output = buf.getvalue()
            self.assertIn("saved 3 lines", output)

    def test_unknown_dataset_raises_clear_error_with_available_names(self) -> None:
        with self.assertRaises(ValueError) as ctx:
            fetch_datasets.download_dataset("nonexistent-dataset")
        msg = str(ctx.exception)
        self.assertIn("nonexistent-dataset", msg)
        for name in ("loghub-openssh", "loghub-linux", "loghub-windows", "loghub-apache"):
            self.assertIn(name, msg)


if __name__ == "__main__":
    unittest.main()
