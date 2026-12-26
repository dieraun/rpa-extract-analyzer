"""Tests for the read-only RPA header/index parser."""

from __future__ import annotations

import hashlib
import pickle
import tempfile
import unittest
import zlib
from unittest import mock
from pathlib import Path

from src.rpa_core.rpa_parser import (
    RpaArchive,
    RpaFormatError,
    RpaLimits,
    RpaReadError,
    RpaSecurityError,
    normalize_archive_name,
    parse_archive,
)
from src.rpa_core.rule_applier import RuleSet, XorRule

STATIC_KEY = 0xDEADBEEF


def _build_index_bytes(index: dict, key: int | None) -> bytes:
    if key is None:
        normalised = index
    else:
        normalised = {
            name: [
                (offset ^ key, length ^ key, prefix)
                for offset, length, prefix in parts
            ]
            for name, parts in index.items()
        }
    return zlib.compress(pickle.dumps(normalised, protocol=2))


def _make_index(
    files: list[tuple[str, bytes, bytes]],
    data_start: int,
    key: int | None,
) -> tuple[dict, list[tuple[int, bytes]]]:
    index: dict[str, list[tuple[int, int, bytes]]] = {}
    records: list[tuple[int, bytes]] = []
    cursor = data_start
    for name, data, prefix in files:
        index[name] = [(cursor, len(prefix) + len(data), prefix)]
        records.append((cursor, data))
        cursor += len(data)
    return index, records


def build_rpa(
    path: Path,
    *,
    version: str = "3.0",
    header_key: int = STATIC_KEY,
    index_key: int | None = None,
    files: list[tuple[str, bytes, bytes]] | None = None,
    index_payload: bytes | None = None,
) -> Path:
    """Write a small RPA fixture using the official synthetic-prefix layout."""

    files = files if files is not None else [("images/background.png", b"PNGDATA", b"PREFIX!!")]
    if index_key is None:
        index_key = header_key if version != "2.0" else None
    if version == "2.0":
        header_template = "RPA-2.0 {offset:016X}\n"
        header_key_text = ""
    else:
        header_template = f"RPA-{version} {{offset:016X}} {{key:08X}}\n"
        header_key_text = header_key

    def render(offset: int) -> bytes:
        if version == "2.0":
            return header_template.format(offset=offset).encode("ascii")
        return header_template.format(offset=offset, key=header_key_text).encode("ascii")

    header_len = len(render(0))
    data_start = header_len
    if index_payload is None:
        for _ in range(8):
            index, records = _make_index(files, data_start, index_key)
            compressed = _build_index_bytes(index, index_key)
            new_start = header_len + len(compressed)
            if new_start == data_start:
                break
            data_start = new_start
        else:
            raise AssertionError("fixture index did not converge")
    else:
        compressed = index_payload
        data_start = header_len + len(compressed)
        _, records = _make_index(files, data_start, index_key)

    with path.open("wb") as handle:
        handle.write(render(header_len))
        handle.write(compressed)
        for _offset, data in records:
            assert handle.tell() == _offset
            handle.write(data)
    return path

RENPY_V3_DYNAMIC_MASK = 0x6F0B28EF


def build_dynamic_mask_rpa(
    path: Path,
    *,
    files: list[tuple[str, bytes]] | None = None,
    decoy_key: int = 0x4655434B,
    gap: bytes = b"\x00" * 17,
) -> Path:
    """Build a synthetic RPA-3.0 archive using the dynamic offset/size mask."""

    files = files if files is not None else [
        ("fonts/demo.bin", b"FONT-DATA"),
        ("images/picture.bin", b"\x89PNG\r\n\x1a\n" + b"A" * 64),
        ("cache/table.rpyb", b"RENPY-LOADER-INDEX"),
    ]
    marker = b"Made with Ren'Py."
    header_len = len(f"RPA-3.0 {0:016X} {decoy_key:08X}\n".encode("ascii"))
    data_start = header_len + len(marker)
    cursor = data_start
    index: dict[str, list[tuple[int, int, bytes]]] = {}
    records: list[tuple[int, bytes]] = []
    for name, data in files:
        index[name] = [
            (cursor ^ RENPY_V3_DYNAMIC_MASK, len(data) ^ RENPY_V3_DYNAMIC_MASK, b"")
        ]
        records.append((cursor, data))
        cursor += len(data) + len(gap)
    compressed = zlib.compress(pickle.dumps(index, protocol=2))
    index_offset = cursor
    header = f"RPA-3.0 {index_offset:016X} {decoy_key:08X}\n".encode("ascii")
    with path.open("wb") as handle:
        handle.write(header)
        handle.write(marker)
        for offset, data in records:
            assert handle.tell() == offset
            handle.write(data)
            handle.write(gap)
        assert handle.tell() == index_offset
        handle.write(compressed)
    return path


def build_multipart_rpa(
    path: Path, name: str, segments: list[tuple[bytes, bytes]], *, key: int = STATIC_KEY
) -> Path:
    """Build an RPA-3.0 fixture whose entry contains several index parts."""

    header_len = len(f"RPA-3.0 {0:016X} {key:08X}\n".encode("ascii"))
    data_start = header_len
    records: list[tuple[int, bytes]] = []
    for _ in range(8):
        cursor = data_start
        parts: list[tuple[int, int, bytes]] = []
        records = []
        for data, prefix in segments:
            parts.append((cursor, len(prefix) + len(data), prefix))
            records.append((cursor, data))
            cursor += len(data)
        compressed = _build_index_bytes({name: parts}, key)
        new_start = header_len + len(compressed)
        if new_start == data_start:
            break
        data_start = new_start
    else:
        raise AssertionError("multipart fixture index did not converge")
    header = f"RPA-3.0 {header_len:016X} {key:08X}\n".encode("ascii")
    with path.open("wb") as handle:
        handle.write(header)
        handle.write(compressed)
        for offset, data in records:
            assert handle.tell() == offset
            handle.write(data)
    return path


class RpaParserTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_rpa3_roundtrip_with_prefix(self) -> None:
        path = build_rpa(self.root / "game.rpa")
        archive = parse_archive(path)
        self.assertEqual(archive.version, "RPA-3.0")
        self.assertEqual(archive.selection, "header-key")
        self.assertEqual(archive.list_names(), ["images/background.png"])
        self.assertEqual(archive.read_entry("images/background.png"), b"PREFIX!!PNGDATA")
        self.assertEqual(archive.applied_offset_key, STATIC_KEY)
        self.assertEqual(archive.header_key, STATIC_KEY)

    def test_rpa2_has_no_key(self) -> None:
        path = build_rpa(
            self.root / "game.rpa",
            version="2.0",
            header_key=0,
            files=[("audio/theme.ogg", b"OGGDATA", b"")],
        )
        archive = parse_archive(path)
        self.assertIsNone(archive.header_key)
        self.assertIsNone(archive.applied_offset_key)
        self.assertEqual(archive.read_entry("audio/theme.ogg"), b"OGGDATA")

    def test_static_rule_overrides_decoy_header_key(self) -> None:
        path = build_rpa(
            self.root / "game.rpa",
            header_key=0x11111111,
            index_key=STATIC_KEY,
        )
        with self.assertRaises(RpaFormatError):
            parse_archive(path)

        rules = RuleSet(
            [
                XorRule(key=STATIC_KEY, target="offset", rule_id="xor-0001"),
                XorRule(key=STATIC_KEY, target="size", rule_id="xor-0002"),
            ]
        )
        archive = parse_archive(path, rules=rules)
        self.assertTrue(archive.selection.startswith("rules"))
        self.assertEqual(archive.read_entry("images/background.png"), b"PREFIX!!PNGDATA")

    def test_rpa32_and_rpa40_headers(self) -> None:
        for version in ("3.2", "4.0"):
            with self.subTest(version=version):
                path = build_rpa(self.root / f"game-{version}.rpa", version=version)
                archive = parse_archive(path)
                self.assertEqual(archive.version, f"RPA-{version}")
                self.assertEqual(archive.read_entry("images/background.png"), b"PREFIX!!PNGDATA")

    def test_multiple_index_parts_are_concatenated(self) -> None:
        path = build_multipart_rpa(
            self.root / "game.rpa",
            "video/intro.webm",
            [(b"PART1", b"P1"), (b"PART2", b"P2")],
        )
        archive = parse_archive(path)
        entry = archive.get_entry("video/intro.webm")
        self.assertEqual(len(entry.parts), 2)
        self.assertEqual(archive.read_entry(entry), b"P1PART1P2PART2")

    def test_malicious_pickle_is_rejected_before_extraction(self) -> None:
        header = b"RPA-2.0 0000000000000019\n"
        malicious = zlib.compress(b"cbuiltins\neval\n(S'1+1'\ntR.")
        path = self.root / "evil.rpa"
        path.write_bytes(header + malicious)
        with self.assertRaises(RpaSecurityError):
            parse_archive(path)

    def test_zlib_bomb_is_rejected(self) -> None:
        path = build_rpa(self.root / "game.rpa")
        limits = RpaLimits(max_index_bytes=16)
        with self.assertRaises(RpaSecurityError):
            parse_archive(path, limits=limits)

    def test_path_traversal_is_rejected(self) -> None:
        path = build_rpa(
            self.root / "game.rpa",
            files=[("../escape.bin", b"BAD", b"")],
        )
        with self.assertRaises(RpaFormatError):
            parse_archive(path)

    def test_absolute_and_windows_paths_are_rejected(self) -> None:
        for name in ("/etc/passwd", "C:/windows/system32/x.dll", "a\\..\\b", "CON", "a:b"):
            with self.subTest(name=name):
                with self.assertRaises(RpaFormatError):
                    normalize_archive_name(name)

    def test_archive_is_not_modified(self) -> None:
        path = build_rpa(self.root / "game.rpa")
        before = hashlib.sha256(path.read_bytes()).hexdigest()
        archive = parse_archive(path)
        archive.read_entry("images/background.png")
        after = hashlib.sha256(path.read_bytes()).hexdigest()
        self.assertEqual(before, after)

    def test_empty_archive(self) -> None:
        path = build_rpa(self.root / "empty.rpa", files=[])
        archive = parse_archive(path)
        self.assertEqual(archive.entries, ())

    def test_duplicate_normalised_names_are_rejected(self) -> None:
        path = build_rpa(
            self.root / "game.rpa",
            files=[
                ("a\\b.txt", b"one", b""),
                ("a/b.txt", b"two", b""),
            ],
        )
        with self.assertRaises(RpaFormatError):
            parse_archive(path)

    def test_plain_index_does_not_run_xor_transform(self) -> None:
        path = build_rpa(self.root / "game.rpa")
        with mock.patch.object(
            XorRule, "apply_bytes", side_effect=AssertionError("XOR should be lazy")
        ):
            archive = parse_archive(path)
        self.assertEqual(archive.read_entry("images/background.png"), b"PREFIX!!PNGDATA")

    def test_index_xor_with_header_key_is_supported(self) -> None:
        # Build normally, then XOR the compressed index bytes in place.  The
        # header key is reused as the index transform fallback.
        path = build_rpa(self.root / "game.rpa")
        archive = parse_archive(path)
        header_len = len(archive.header_line.encode("ascii")) + 1
        raw = bytearray(path.read_bytes())
        key_bytes = STATIC_KEY.to_bytes(4, "big")
        for index in range(archive.index_offset, archive.index_end):
            raw[index] ^= key_bytes[(index - archive.index_offset) % len(key_bytes)]
        path.write_bytes(bytes(raw))
        archive2 = parse_archive(path)
        self.assertEqual(archive2.read_entry("images/background.png"), b"PREFIX!!PNGDATA")

    def test_xor_compressed_and_raw_pickle_indexes(self) -> None:
        # XORed raw pickle index (RPA-1 style payload with an RPA-3 header).
        header_len = len(f"RPA-3.0 {0:016X} {STATIC_KEY:08X}\n".encode("ascii"))
        payload = b""
        data_start = header_len
        data = b"RAWDATA"
        for _ in range(10):
            index = {
                "data/file.bin": [
                    (data_start ^ STATIC_KEY, len(data) ^ STATIC_KEY, b"")
                ]
            }
            raw_pickle = pickle.dumps(index, protocol=2)
            key_bytes = STATIC_KEY.to_bytes(4, "big")
            payload = bytes(
                byte ^ key_bytes[position % 4]
                for position, byte in enumerate(raw_pickle)
            )
            new_start = header_len + len(payload)
            if new_start == data_start:
                break
            data_start = new_start
        else:
            self.fail("fixture offsets did not converge")
        path = self.root / "raw-xor.rpa"
        header = f"RPA-3.0 {header_len:016X} {STATIC_KEY:08X}\n".encode("ascii")
        with path.open("wb") as handle:
            handle.write(header)
            handle.write(payload)
            self.assertEqual(handle.tell(), data_start)
            handle.write(data)
        archive = parse_archive(path)
        self.assertIn("header-key", archive.selection)
        self.assertTrue(any("raw-pickle" in item for item in archive.warnings))
        self.assertEqual(archive.read_entry("data/file.bin"), data)

    def test_candidate_scoring_avoids_materializing_parts(self) -> None:
        from src.rpa_core import rpa_parser

        raw_entries = [
            ("data/file.bin", [(100 ^ 0x1234, 10 ^ 0x1234, b"")])
        ]
        candidates = rpa_parser._build_key_candidates(
            0x1234,
            RuleSet(
                [
                    XorRule(key=0x9999, target="offset", rule_id="xor-0001"),
                    XorRule(key=0x8888, target="size", rule_id="xor-0002"),
                ]
            ),
        )
        common = {
            "file_size": 1000,
            "header_size": 20,
            "index_offset": 20,
            "index_end": 50,
            "header_has_key": True,
        }
        best = None
        for candidate in candidates:
            score, decoded = rpa_parser._score_candidate(raw_entries, candidate, **common)
            self.assertEqual(decoded, [])
            if best is None or score > best[0]:
                best = (score, candidate)
        self.assertIsNotNone(best)
        _, materialized = rpa_parser._decode_best_candidate(
            raw_entries, best[1], **common
        )
        self.assertEqual(len(materialized), 1)
        self.assertEqual(materialized[0][1][0].offset, 100)
        self.assertEqual(materialized[0][1][0].length, 10)

    def test_dynamic_mask_rpa3_roundtrip_without_rules(self) -> None:
        files = [
            ("fonts/demo.bin", b"FONT-DATA"),
            ("images/picture.bin", b"\x89PNG\r\n\x1a\n" + b"A" * 64),
            ("cache/table.rpyb", b"RENPY-LOADER-INDEX"),
        ]
        path = build_dynamic_mask_rpa(self.root / "dynamic.rpa", files=files)
        archive = parse_archive(path)
        self.assertEqual(archive.version, "RPA-3.0")
        self.assertEqual(archive.header_key, 0x4655434B)
        self.assertEqual(archive.selection, "dynamic-mask:renpy-v3")
        self.assertEqual(archive.applied_offset_key, RENPY_V3_DYNAMIC_MASK)
        self.assertEqual(archive.applied_size_key, RENPY_V3_DYNAMIC_MASK)
        self.assertEqual(sorted(archive.list_names()), sorted(name for name, _ in files))
        for name, data in files:
            self.assertEqual(archive.read_entry(name), data)

    def test_to_dict_is_json_ready(self) -> None:
        import json

        path = build_rpa(self.root / "game.rpa")
        archive = parse_archive(path)
        json.dumps(archive.to_dict())
        self.assertEqual(archive.to_dict()["entry_count"], 1)

    def test_read_bounded_entry(self) -> None:
        path = build_rpa(self.root / "game.rpa")
        archive = parse_archive(path)
        with self.assertRaises(RpaReadError):
            archive.read_entry("images/background.png", max_bytes=3)


if __name__ == "__main__":
    unittest.main()
