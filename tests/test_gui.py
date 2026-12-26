"""Headless tests for GUI helpers and the packaged-exe smoke hook."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from src import __version__
from src.gui import AnalyzerApp, _atomic_json, _unique_subdir, main
from src.update_checker import UpdateInfo
from src.utils.io_utils import is_within
from tests.test_rpa_parser import build_rpa


def _pump(root, app, timeout: float = 20.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        root.update()
        if not app.busy:
            return True
        time.sleep(0.02)
    return False


class GuiHelperTests(unittest.TestCase):
    def test_smoke_test_exit_code(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = main(["--smoke-test"])
        self.assertEqual(code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["rules"], 1)

    def test_atomic_json_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "rules.json"
            _atomic_json(target, {"ok": True, "规则": "测试"})
            self.assertEqual(json.loads(target.read_text(encoding="utf-8"))["ok"], True)

    def test_is_within(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertTrue(is_within(root, root / "sub" / "file"))
            self.assertFalse(is_within(root, root.parent / "outside"))

    def test_ensure_outside_game_rejects_target_inside_root(self) -> None:
        from src.i18n import Translator

        with tempfile.TemporaryDirectory() as tmp:
            game = Path(tmp) / "game"
            game.mkdir()
            app = AnalyzerApp.__new__(AnalyzerApp)
            app.game_root = game
            app.translator = Translator("en")
            with mock.patch("src.gui.messagebox.showerror") as showerror:
                self.assertFalse(app._ensure_outside_game(game / "video.mp4", "Output MP4"))
                showerror.assert_called_once()
            with mock.patch("src.gui.messagebox.showerror") as showerror:
                self.assertTrue(
                    app._ensure_outside_game(Path(tmp) / "video.mp4", "Output MP4")
                )
                showerror.assert_not_called()

    def test_unique_subdir(self) -> None:
        used: set[str] = set()
        self.assertEqual(_unique_subdir("game", used), "game")
        self.assertEqual(_unique_subdir("game", used), "game_2")
        self.assertEqual(_unique_subdir("game", used), "game_3")

    def test_translator_accepts_key_template_value(self) -> None:
        from src.i18n import Translator

        app = AnalyzerApp.__new__(AnalyzerApp)
        app.translator = Translator("zh_CN")
        line = app._t(
            "log.rule_line",
            rule_id="asm-xor-0001",
            target="unknown",
            key="0xFFFF",
            confidence=0.35,
        )
        self.assertIn("asm-xor-0001", line)
        self.assertIn("key=0xFFFF", line)
        direct = Translator("en")(
            "log.rule_line",
            rule_id="asm-xor-0001",
            target="unknown",
            key="0xAAAA",
            confidence=0.5,
        )
        self.assertIn("key=0xAAAA", direct)

    def test_selected_archives_and_select_all(self) -> None:
        class _FakeTree:
            def __init__(self, rows: dict[str, tuple[str, str]]) -> None:
                self.rows = rows
                self._selection: tuple[str, ...] = ()

            def selection(self) -> tuple[str, ...]:
                return self._selection

            def item(self, iid: str, option: str):
                if option == "values":
                    return self.rows.get(iid, ())
                return None

            def get_children(self) -> tuple[str, ...]:
                return tuple(self.rows)

            def selection_set(self, items: tuple[str, ...]) -> None:
                self._selection = tuple(items)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            archives = [base / "a.rpa", base / "b.rpa", base / "c.rpa"]
            app = AnalyzerApp.__new__(AnalyzerApp)
            app.archives = list(archives)
            app.archive_tree = _FakeTree(
                {
                    "i1": (str(archives[0]), "1 B"),
                    "i2": (str(archives[1]), "2 B"),
                    "i3": (str(archives[2]), "3 B"),
                    "bad": (str(base / "not-in-scan.rpa"), "3 B"),
                }
            )
            self.assertEqual(app._selected_archives(), [])
            app.archive_tree.selection_set(("i2", "bad", "i1", "i2"))
            self.assertEqual(app._selected_archives(), [archives[1], archives[0]])
            self.assertEqual(app._on_archive_select_all(), "break")
            self.assertEqual(app._selected_archives(), archives)

    def test_gui_scan_analyze_export_workflow(self) -> None:
        try:
            import tkinter as tk
        except ImportError as exc:
            self.skipTest(f"tkinter 不可用: {exc}")
        with tempfile.TemporaryDirectory() as tmp:
            root_dir = Path(tmp)
            game = root_dir / "game"
            (game / "renpy").mkdir(parents=True)
            # The GUI callback contract is tested with a deterministic analyser
            # report: py_compile would emit the host bytecode version, which
            # uncompyle6 does not support on every Python version the project
            # supports (for example the Windows Python 3.14 build).
            loader_source = game / "renpy" / "loader.py"
            loader_source.write_text(
                "KEY = 0x1234\nvalue = raw ^ KEY\n",
                encoding="utf-8",
            )
            analysis_report = {
                "schema": "rpa-loader-analyzer/rules-v1",
                "source": str(loader_source),
                "analysis": "ast",
                "parse": {"ok": True, "mode": "ast", "warnings": []},
                "rules": [
                    {
                        "id": "xor-0001",
                        "target": "offset",
                        "key_int": 0x1234,
                        "key_hex": "0x1234",
                        "key_bytes_hex": None,
                        "confidence": 0.85,
                    }
                ],
                "findings": [],
                "warnings": [],
                "stats": {"xor_nodes": 1, "rule_count": 1},
            }
            build_rpa(game / "game.rpa")
            work = root_dir / "work"

            try:
                root = tk.Tk()
            except tk.TclError as exc:
                self.skipTest(f"无可用图形环境: {exc}")
            root.withdraw()
            app = AnalyzerApp(
                root,
                settings_path=root_dir / "settings.json",
                startup_update_check=False,
            )
            app.work_dir.set(str(work))
            app.game_dir.set(str(game))
            try:
                with mock.patch("src.gui.messagebox.showinfo"), mock.patch(
                    "src.gui.messagebox.showwarning"
                ), mock.patch("src.gui.messagebox.showerror"):
                    app._start_scan()
                    self.assertTrue(_pump(root, app))
                    self.assertEqual(len(app.archives), 1)
                    app.loader_path.set(str(loader_source))
                    with mock.patch(
                        "src.gui.analyze_loader", return_value=analysis_report
                    ) as analyzer:
                        app._start_analysis()
                        self.assertTrue(_pump(root, app))
                        analyzer.assert_called_once_with(loader_source)
                    self.assertTrue((work / "rules.json").is_file())
                    saved_report = json.loads(
                        (work / "rules.json").read_text(encoding="utf-8")
                    )
                    self.assertEqual(saved_report["rules"][0]["key_hex"], "0x1234")
                    log_text = "\n".join(app._log_lines)
                    self.assertIn("key=0x1234", log_text)
                    self.assertNotIn("ERROR", log_text)
                    with mock.patch(
                        "src.gui.messagebox.showwarning"
                    ) as showwarning:
                        app._start_export()
                        self.assertEqual(showwarning.call_count, 1)
                        self.assertEqual(
                            showwarning.call_args.args[0],
                            app._t("message.export_no_selection.title"),
                        )
                    app.archive_tree.selection_set(
                        app.archive_tree.get_children()[0]
                    )
                    app._start_export()
                    self.assertTrue(_pump(root, app))
                    self.assertTrue(
                        (
                            work
                            / "export"
                            / "game"
                            / "images"
                            / "background.png"
                        ).is_file()
                    )
                    self.assertEqual(app.export_progress.get(), 100.0)
            finally:
                app._on_close()

    def test_gui_language_switch_rebuilds_ui_and_persists(self) -> None:
        try:
            import tkinter as tk
        except ImportError as exc:
            self.skipTest(f"tkinter 不可用: {exc}")
        with tempfile.TemporaryDirectory() as tmp:
            settings = Path(tmp) / "settings.json"
            try:
                root = tk.Tk()
            except tk.TclError as exc:
                self.skipTest(f"无可用图形环境: {exc}")
            root.withdraw()
            app = AnalyzerApp(
                root,
                settings_path=settings,
                startup_update_check=False,
            )
            try:
                self.assertEqual(app.language, "zh_CN")
                self.assertEqual(app._t("tabs.scan"), "1. 扫描与分析")
                app.language_label_var.set("English")
                app._on_language_selected()
                root.update()
                self.assertEqual(app.language, "en")
                self.assertEqual(app._t("tabs.scan"), "1. Scan & Analyze")
                self.assertEqual(json.loads(settings.read_text(encoding="utf-8"))["language"], "en")
                app.language_label_var.set("简体中文")
                app._on_language_selected()
                root.update()
                self.assertEqual(app.language, "zh_CN")
            finally:
                app._on_close()

    def test_about_dialog_shows_developer_and_build(self) -> None:
        try:
            import tkinter as tk
        except ImportError as exc:
            self.skipTest(f"tkinter 不可用: {exc}")
        try:
            root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f"无可用图形环境: {exc}")
        root.withdraw()
        app = AnalyzerApp(
            root,
            settings_path=Path(tempfile.gettempdir()) / "rpa-gui-test-settings.json",
            startup_update_check=False,
        )

        def _texts(widget) -> list[str]:
            values: list[str] = []
            for child in widget.winfo_children():
                try:
                    values.append(str(child.cget("text")))
                except Exception:
                    pass
                values.extend(_texts(child))
            return values

        try:
            app._show_about()
            root.update()
            dialogs = [
                child
                for child in root.winfo_children()
                if isinstance(child, tk.Toplevel)
            ]
            self.assertEqual(len(dialogs), 1)
            texts = " ".join(_texts(dialogs[0]))
            self.assertIn("dieraun", texts)
            self.assertIn(__version__, texts)
            self.assertIn("MIT", texts)
            dialogs[0].destroy()
        finally:
            app._on_close()

    def test_update_result_handling(self) -> None:
        try:
            import tkinter as tk
        except ImportError as exc:
            self.skipTest(f"tkinter 不可用: {exc}")
        try:
            root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f"无可用图形环境: {exc}")
        root.withdraw()
        app = AnalyzerApp(
            root,
            settings_path=Path(tempfile.gettempdir()) / "rpa-gui-test-settings-2.json",
            startup_update_check=False,
        )
        try:
            with mock.patch("src.gui.messagebox.showinfo") as info_box, mock.patch(
                "src.gui.messagebox.askyesno", return_value=False
            ), mock.patch("src.gui.messagebox.showwarning") as warn_box:
                app._handle_update_info(
                    UpdateInfo(
                        current_version="1.0.0",
                        latest_version="1.0.0",
                        update_available=False,
                    ),
                    manual=True,
                )
                info_box.assert_called_once()
                app._handle_update_info(
                    UpdateInfo(
                        current_version="1.0.0",
                        latest_version="1.1.0",
                        update_available=True,
                        release_url="https://example.invalid/release",
                    ),
                    manual=False,
                )
                app._handle_update_info(
                    UpdateInfo(current_version="1.0.0", error="offline"),
                    manual=True,
                )
                warn_box.assert_called_once()
        finally:
            app._on_close()


if __name__ == "__main__":
    unittest.main()
