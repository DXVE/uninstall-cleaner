import json
import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from uninstall_cleaner import paths, registry
from uninstall_cleaner.models import (
    ActionKind,
    Category,
    Finding,
    Hive,
    InstalledApp,
    Risk,
    ScanOptions,
)
from uninstall_cleaner.remover import Remover
from uninstall_cleaner.scanner import Scanner, _AppIndex


class PathGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows only")
        self.program_files = paths.env_path("ProgramFiles")
        if not self.program_files:
            self.skipTest("ProgramFiles is not set")

    def test_child_of_program_files_is_allowed(self) -> None:
        self.assertEqual(paths.protected_reason(os.path.join(self.program_files, "Foo")), "")
        self.assertEqual(paths.protected_reason(os.path.join(self.program_files, "FooBar")), "")

    def test_program_files_root_is_blocked(self) -> None:
        self.assertIn("根目录", paths.protected_reason(self.program_files))

    def test_windows_directory_is_blocked(self) -> None:
        windows = paths.env_path("SystemRoot")
        self.assertIn("Windows", paths.protected_reason(os.path.join(windows, "System32")))

    def test_recycle_bin_name_is_blocked(self) -> None:
        self.assertIn("保留目录", paths.protected_reason(r"C:\$Recycle.Bin"))


class CommandSplitTests(unittest.TestCase):
    def test_quoted_path(self) -> None:
        self.assertEqual(
            registry.split_command('"C:\\Program Files\\Demo\\app.exe" -x'),
            ("C:\\Program Files\\Demo\\app.exe", "-x"),
        )

    def test_unquoted_path_with_spaces(self) -> None:
        self.assertEqual(
            registry.split_command(r"C:\Program Files\Demo\uninstall.exe /S"),
            (r"C:\Program Files\Demo\uninstall.exe", "/S"),
        )

    def test_plain_command(self) -> None:
        self.assertEqual(registry.split_command("setup.exe"), ("setup.exe", ""))


class ContainerScanTests(unittest.TestCase):
    def _vendor_findings(self, layout: dict[str, str], keywords: list[str]) -> list[str]:
        with tempfile.TemporaryDirectory(prefix="uc_test_") as base:
            vendor = Path(base) / "Vendor"
            for rel, content in layout.items():
                target = vendor / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
            scanner = Scanner(ScanOptions(keywords=keywords))
            scanner._index = _AppIndex([], [], [])
            scanner._consider_dir(str(vendor), Category.INSTALL_DIR, expand_container=True)
            return [Path(finding.location).name for finding in scanner._findings.values()]

    def test_vendor_with_stray_file_expands_to_child(self) -> None:
        names = self._vendor_findings({"App/app.exe": "x", "readme.txt": "x"}, ["app"])
        self.assertEqual(names, ["App"])

    def test_app_with_generic_bin_does_not_expand(self) -> None:
        layout = {"bin/app.exe": "x", "readme.txt": "x"}
        # 通用子目录不构成厂商容器，命中父名时整条上报父目录
        self.assertEqual(self._vendor_findings(layout, ["vendor"]), ["Vendor"])
        # 只用子目录名检索时不会把 bin 这类内部目录当成独立残留
        self.assertEqual(self._vendor_findings(layout, ["bin"]), [])

    def test_vendor_with_multiple_apps_expands(self) -> None:
        names = self._vendor_findings(
            {"AppOne/app.exe": "x", "AppTwo/app.exe": "x"}, ["app"]
        )
        self.assertEqual(sorted(names), ["AppOne", "AppTwo"])

    def test_vendor_with_top_level_exe_and_multiple_apps_expands(self) -> None:
        names = self._vendor_findings(
            {"vendor.exe": "x", "AppOne/app.exe": "x", "AppTwo/app.exe": "x"}, ["app"]
        )
        self.assertEqual(sorted(names), ["AppOne", "AppTwo"])

    def test_installed_child_is_downgraded_not_silenced(self) -> None:
        with tempfile.TemporaryDirectory(prefix="uc_test_") as base:
            vendor = Path(base) / "Vendor"
            installed = vendor / "AppOne"
            installed.mkdir(parents=True)
            (installed / "app.exe").write_text("x", encoding="utf-8")
            (vendor / "vendor.exe").write_text("x", encoding="utf-8")
            scanner = Scanner(ScanOptions(keywords=["appone"]))
            scanner._index = _AppIndex(
                [], [], [(paths.norm(str(installed)), InstalledApp("AppOne"))]
            )
            scanner._consider_dir(str(vendor), Category.INSTALL_DIR, expand_container=True)
            findings = list(scanner._findings.values())
        self.assertEqual([item.name for item in findings], ["AppOne"])
        self.assertEqual(findings[0].risk, Risk.LOW)
        self.assertIn("存在对应已安装程序", findings[0].reasons[0])

    def test_container_with_installed_child_is_never_reported_whole(self) -> None:
        with tempfile.TemporaryDirectory(prefix="uc_test_") as base:
            vendor = Path(base) / "Tencent"
            installed = vendor / "Weixin"
            installed.mkdir(parents=True)
            (installed / "weixin.exe").write_text("x", encoding="utf-8")
            (vendor / "QQNT").mkdir()
            (vendor / "QQNT" / "qq.exe").write_text("x", encoding="utf-8")
            scanner = Scanner(ScanOptions(keywords=["tencent"]))
            scanner._index = _AppIndex(
                [], [], [(paths.norm(str(installed)), InstalledApp("微信"))]
            )
            scanner._consider_dir(str(vendor), Category.INSTALL_DIR, expand_container=True)
            findings = list(scanner._findings.values())
        self.assertNotIn("Tencent", [item.name for item in findings])
        for item in findings:
            self.assertFalse(item.deletable and item.name == "Tencent")

    def test_container_of_installed_apps_reports_nothing_deletable(self) -> None:
        with tempfile.TemporaryDirectory(prefix="uc_test_") as base:
            vendor = Path(base) / "Vendor"
            for name in ("AppOne", "AppTwo"):
                child = vendor / name
                child.mkdir(parents=True)
                (child / "app.exe").write_text("x", encoding="utf-8")
            scanner = Scanner(ScanOptions(keywords=["vendor"]))
            scanner._index = _AppIndex(
                [],
                [],
                [
                    (paths.norm(str(vendor / "AppOne")), InstalledApp("AppOne")),
                    (paths.norm(str(vendor / "AppTwo")), InstalledApp("AppTwo")),
                ],
            )
            scanner._consider_dir(str(vendor), Category.INSTALL_DIR, expand_container=True)
            findings = list(scanner._findings.values())
        # 容器内的已安装程序不可整体上报，各子项均为受保护状态
        self.assertNotIn("Vendor", [item.name for item in findings])
        for item in findings:
            self.assertTrue(item.protected)
            self.assertFalse(item.deletable)


class KeywordScopeTests(unittest.TestCase):
    """关键词只比对扫描根之后的部分，避免扫描根名称污染结果。"""

    def test_scan_root_prefix_is_stripped_from_filesystem_path(self) -> None:
        with tempfile.TemporaryDirectory(prefix="uc_local_") as base:
            path = os.path.join(base, "Programs", "magpie")
            os.makedirs(path)
            with patch.dict(os.environ, {"LOCALAPPDATA": base}):
                # 更具体的根优先匹配，扫描范围是 %LOCALAPPDATA%\Programs 时只剩应用名
                self.assertEqual(paths.strip_scan_prefix(path), "magpie")

    def test_scan_root_prefix_is_stripped_from_registry_path(self) -> None:
        self.assertEqual(
            paths.strip_scan_prefix(r"HKEY_CURRENT_USER\SOFTWARE\360zip"),
            "360zip",
        )
        self.assertEqual(
            paths.strip_scan_prefix(r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\360Safe"),
            "360Safe",
        )

    def test_path_outside_any_root_is_unchanged(self) -> None:
        self.assertEqual(paths.strip_scan_prefix(r"Q:\Elsewhere\Thing"), r"Q:\Elsewhere\Thing")

    def test_user_name_does_not_match_every_directory(self) -> None:
        with tempfile.TemporaryDirectory(prefix="uc_kwscope_") as base:
            root = Path(base) / "AppData" / "Local"
            (root / "Alpha").mkdir(parents=True)
            (root / "Beta").mkdir()
            scanner = Scanner(ScanOptions(keywords=["users"]))
            scanner._index = _AppIndex([], [], [])
            with patch.object(paths, "scan_roots", return_value=[(str(root), Category.USER_DATA)]):
                scanner._scan_directories()
            self.assertEqual(list(scanner._findings.values()), [])

    def test_registry_hive_name_does_not_match_every_key(self) -> None:
        scanner = Scanner(ScanOptions(keywords=["software"]))
        self.assertEqual(scanner._keyword_hits("360zip", paths.strip_scan_prefix(r"HKEY_CURRENT_USER\SOFTWARE\360zip")), [])
        self.assertEqual(
            scanner._keyword_hits("Windows", paths.strip_scan_prefix(r"HKEY_CURRENT_USER\SOFTWARE\Windows")),
            [],
        )

    def test_directory_name_still_matches(self) -> None:
        with tempfile.TemporaryDirectory(prefix="uc_kwname_") as base:
            root = Path(base)
            (root / "omp").mkdir()
            scanner = Scanner(ScanOptions(keywords=["omp"]))
            scanner._index = _AppIndex([], [], [])
            with patch.object(paths, "scan_roots", return_value=[(str(root), Category.USER_DATA)]):
                scanner._scan_directories()
            self.assertEqual([item.name for item in scanner._findings.values()], ["omp"])


class ProfileDirScanTests(unittest.TestCase):
    """用户主目录下点目录的候选枚举与关键词匹配。"""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="uc_profile_")
        self.home = Path(self.tmp.name)
        self.env = patch.dict(os.environ, {"USERPROFILE": str(self.home)})
        self.env.start()

    def tearDown(self) -> None:
        self.env.stop()
        self.tmp.cleanup()

    def _scan(self, **options) -> list[Finding]:
        scanner = Scanner(ScanOptions(**options))
        scanner._index = _AppIndex([], [], [])
        with patch.object(paths, "scan_roots", return_value=[]), patch.object(
            paths, "drive_roots", return_value=[]
        ):
            scanner._scan_directories()
        return list(scanner._findings.values())

    def test_keyword_matches_hidden_dir(self) -> None:
        (self.home / ".omp" / "bin").mkdir(parents=True)
        (self.home / ".omp" / "config.toml").write_text("x", encoding="utf-8")
        findings = self._scan(keywords=["omp"])
        self.assertEqual([Path(item.location).name for item in findings], [".omp"])
        self.assertEqual(findings[0].risk, Risk.MEDIUM)

    def test_shared_container_expands_to_app_dirs(self) -> None:
        (self.home / ".cache" / "app-a").mkdir(parents=True)
        (self.home / ".config" / "app-b").mkdir(parents=True)
        (self.home / ".local" / "share" / "app-c").mkdir(parents=True)
        names = sorted(Path(item.location).name for item in self._scan(keywords=["app"]))
        self.assertEqual(names, ["app-a", "app-b", "app-c"])

    def test_private_dir_is_skipped(self) -> None:
        (self.home / ".ssh").mkdir()
        (self.home / ".ssh" / "id_ed25519").write_text("x", encoding="utf-8")
        self.assertEqual(self._scan(keywords=["ssh"]), [])

    def test_local_tool_dirs_are_skipped(self) -> None:
        (self.home / ".local" / "bin").mkdir(parents=True)
        (self.home / ".local" / "bin" / "uv.exe").write_text("x", encoding="utf-8")
        (self.home / ".local" / "share" / "app-c").mkdir(parents=True)
        names = [Path(item.location).name for item in self._scan(keywords=["uv", "app"])]
        self.assertEqual(names, ["app-c"])


class PrivateDirTests(unittest.TestCase):
    """凭据目录与用户配置目录在任何扫描位置都不可删。"""

    def test_credential_dir_names_are_protected(self) -> None:
        for path in (
            r"C:\ProgramData\ssh",
            r"D:\Users\Someone\.ssh",
            r"Z:\家主机\.gnupg",
            r"C:\Users\Someone\.aws",
            r"C:\Users\Someone\.kube",
        ):
            self.assertIn("凭据", paths.protected_reason(path))

    def test_credential_dir_inside_container_is_skipped(self) -> None:
        with tempfile.TemporaryDirectory(prefix="uc_cred_") as base:
            home = Path(base) / "home"
            secret = home / ".ssh"
            secret.mkdir(parents=True)
            (secret / "id_ed25519").write_text("x", encoding="utf-8")
            scanner = Scanner(ScanOptions(keywords=["ssh"]))
            scanner._index = _AppIndex([], [], [])
            scanner._consider_dir(str(secret), Category.USER_DATA, expand_container=False)
            self.assertEqual(list(scanner._findings.values()), [])

    def test_user_profile_dir_is_protected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="uc_profile_") as base:
            home = Path(base) / "Someone"
            home.mkdir()
            (home / "NTUSER.DAT").write_text("x", encoding="utf-8")
            self.assertIn("用户配置目录", paths.protected_reason(str(home)))
            self.assertEqual(paths.protected_reason(str(home / "Documents")), "")


class LiveVendorAndReferenceTests(unittest.TestCase):
    """在用厂商的数据目录与系统引用位置不作为可删残留。"""

    def _scan(self, path: str, keywords: list[str], index: _AppIndex) -> list[Finding]:
        scanner = Scanner(ScanOptions(keywords=keywords))
        scanner._index = index
        scanner._consider_dir(path, Category.USER_DATA, expand_container=False)
        return list(scanner._findings.values())

    def test_sibling_data_dir_of_live_vendor_is_protected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="uc_vendor_") as base:
            vendor = Path(base) / "Tencent"
            data = vendor / "xwechat"
            data.mkdir(parents=True)
            (data / "config.ini").write_text("x", encoding="utf-8")
            index = _AppIndex(
                [], [], [], {"tencent": InstalledApp("Tencent")}
            )
            findings = self._scan(str(data), ["tencent"], index)
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0].protected)
        self.assertIn("厂商", findings[0].protected_reason)

    def test_vendor_key_matching_install_dir_alias_counts_as_live(self) -> None:
        # 微信的卸载键名是 Weixin，显示名是“微信”，只能靠安装目录对上厂商键
        apps = [
            InstalledApp(
                display_name="微信",
                install_location=r"Q:\Vendor\Weixin",
                publisher="Tencent",
            )
        ]
        tree = {r"SOFTWARE": ["Tencent"], r"SOFTWARE\Tencent": ["Weixin"]}
        with patch.object(registry, "SOFTWARE_ROOTS", [(Hive.HKCU, r"SOFTWARE")]), patch.object(
            registry, "list_subkeys", side_effect=lambda hive, path: tree.get(path, [])
        ):
            vendors = Scanner._live_vendors(apps)
        self.assertIn("tencent", vendors)

    def test_path_reference_protects_directory_and_children(self) -> None:
        with tempfile.TemporaryDirectory(prefix="uc_ref_") as base:
            npm = Path(base) / "npm"
            modules = npm / "node_modules"
            modules.mkdir(parents=True)
            index = _AppIndex([], [], [], {}, [paths.norm(str(npm))])
            findings = self._scan(str(modules), ["node"], index)
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0].protected)
        self.assertIn("引用", findings[0].protected_reason)

    def test_live_command_name_is_protected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="uc_cmd_") as base:
            data = Path(base) / "opencode"
            data.mkdir()
            index = _AppIndex([], [], [], {}, [], [], {"opencode"})
            findings = self._scan(str(data), ["opencode"], index)
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0].protected)

    def test_content_under_live_tool_directory_is_protected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="uc_tool_") as base:
            cache = Path(base) / "npm-cache"
            module = cache / "node_modules" / "leftover"
            module.mkdir(parents=True)
            index = _AppIndex([], [], [], {}, [], [], {"npm"})
            scanner = Scanner(ScanOptions(keywords=["leftover"]))
            scanner._index = index
            scanner._consider_dir(str(module), Category.USER_DATA, expand_container=False)
            self.assertEqual(len(scanner._findings), 1)
            self.assertTrue(next(iter(scanner._findings.values())).protected)

    def test_content_under_installed_app_directory_is_protected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="uc_owned_") as base:
            installed = Path(base) / "AndroidStudio2026.2.1"
            style = installed / "codestyles"
            style.mkdir(parents=True)
            index = _AppIndex(
                [], [("androidstudio2026 2 1", InstalledApp("Android Studio"))], []
            )
            scanner = Scanner(ScanOptions(keywords=["codestyles"]))
            scanner._index = index
            scanner._consider_dir(str(style), Category.USER_DATA, expand_container=False)
            self.assertEqual(len(scanner._findings), 1)
            self.assertTrue(next(iter(scanner._findings.values())).protected)

    def test_msi_registered_folder_belongs_to_installed_app(self) -> None:
        app = InstalledApp("Node.js")
        folder = paths.norm(r"Q:\Vendor\nodejs")
        scanner = Scanner(ScanOptions(keywords=["nodejs"]))
        with patch.object(registry, "msi_folders", return_value=[folder]):
            index = scanner._build_index([app])
        self.assertEqual([item[1].display_name for item in index.locations], ["Node.js"])


class AttributionTests(unittest.TestCase):
    """归属判定不得因通用目录名或发布者名把在用程序的范围扩大到整棵子树。"""

    def test_generic_directory_name_does_not_belong_to_installed_app(self) -> None:
        scanner = Scanner(ScanOptions(keywords=["x"]))
        scanner._index = _AppIndex(
            [], [("kimi code", InstalledApp("Kimi Code")), ("visual studio code", InstalledApp("VS Code"))], []
        )
        # 只认完整词与首词：install、data、code 不能反过来吞并程序名
        for probe in ("install", "uninstall", "data", "code", "zcode"):
            self.assertIsNone(scanner._match_app(probe))
        self.assertEqual(scanner._match_app("kimi code").display_name, "Kimi Code")
        self.assertEqual(scanner._match_app("Visual Studio Code").display_name, "VS Code")

    def test_first_word_of_program_name_belongs_to_it(self) -> None:
        scanner = Scanner(ScanOptions(keywords=["x"]))
        scanner._index = _AppIndex([], [("android studio", InstalledApp("Android Studio"))], [])
        self.assertEqual(scanner._match_app("android").display_name, "Android Studio")

    def test_publisher_name_is_not_attribution(self) -> None:
        app = InstalledApp("Android Studio", publisher="Google LLC")
        scanner = Scanner(ScanOptions(keywords=["x"]))
        scanner._index = _AppIndex([], [], [])
        self.assertIsNone(scanner._match_app("google"))
        self.assertIsNone(scanner._match_app("google llc"))

    def test_deploy_directory_alias_is_not_registered(self) -> None:
        app = InstalledApp("FreeFileSync", install_location=r"Q:\Vendor\FreeFileSync")
        with patch.object(registry, "msi_folders", return_value=[]), patch.object(
            registry, "path_entries", return_value=[]
        ):
            names = [name for name, _ in Scanner(ScanOptions())._build_index([app]).names]
        self.assertIn("freefilesync", names)
        self.assertNotIn("uninstall", names)

    def test_path_commands_come_from_path_entries_only(self) -> None:
        with tempfile.TemporaryDirectory(prefix="uc_cmd_") as base:
            root = Path(base)
            (root / "app.exe").write_text("x", encoding="utf-8")
            (root / "docs.md").write_text("x", encoding="utf-8")
            commands = Scanner._path_commands([str(root)])
        self.assertEqual(commands, {"app"})


class DeepDirectoryTests(unittest.TestCase):
    """卸载后的安装目录常已无主程序，命中名称在更深层时也要上报。"""

    def _scan(self, root: Path, keyword: str, category: Category = Category.INSTALL_DIR) -> list[Finding]:
        scanner = Scanner(ScanOptions(keywords=[keyword]))
        scanner._index = _AppIndex([], [], [])
        with patch.object(paths, "scan_roots", return_value=[(str(root), category)]):
            scanner._scan_directories()
        return list(scanner._findings.values())

    def test_hit_two_levels_below_root_is_reported(self) -> None:
        with tempfile.TemporaryDirectory(prefix="uc_deep_") as base:
            root = Path(base)
            (root / "Vendor" / "Dispatch" / "queue").mkdir(parents=True)
            findings = self._scan(root, "dispatch")
        self.assertEqual([Path(item.location).name for item in findings], ["Dispatch"])

    def test_hit_below_app_directory_is_reported(self) -> None:
        with tempfile.TemporaryDirectory(prefix="uc_deep_") as base:
            root = Path(base)
            app_dir = root / "Product"
            (app_dir / "widget_cache").mkdir(parents=True)
            (app_dir / "product.exe").write_text("x", encoding="utf-8")
            findings = self._scan(root, "widget")
        self.assertEqual([Path(item.location).name for item in findings], ["widget_cache"])

    def test_user_data_is_not_descended(self) -> None:
        # 用户数据目录下多是工具可重建的缓存，逐层下钻会大量误报
        with tempfile.TemporaryDirectory(prefix="uc_deep_") as base:
            root = Path(base)
            (root / "Vendor" / "Dispatch" / "queue").mkdir(parents=True)
            findings = self._scan(root, "dispatch", Category.USER_DATA)
        self.assertEqual(findings, [])


class RegistryDepthTests(unittest.TestCase):
    """注册表深层键可检索，已安装程序的键及其子树不上报。"""

    def _scan_depth(self, keywords: list[str]) -> list[str]:
        tree = {
            r"SOFTWARE": ["Vendor"],
            r"SOFTWARE\Vendor": ["Product"],
            r"SOFTWARE\Vendor\Product": ["DeepProbe"],
            r"SOFTWARE\Vendor\Product\DeepProbe": ["DeeperProbe"],
        }
        scanner = Scanner(ScanOptions(keywords=keywords))
        scanner._index = _AppIndex([], [], [])
        with patch.object(registry, "SOFTWARE_ROOTS", [(Hive.HKCU, r"SOFTWARE")]), patch.object(
            registry, "list_subkeys", side_effect=lambda hive, path: tree.get(path, [])
        ):
            scanner._scan_registry()
        return [finding.name for finding in scanner._findings.values()]

    def test_key_at_fourth_level_is_reachable(self) -> None:
        self.assertEqual(self._scan_depth(["deeperprobe"]), ["DeeperProbe"])

    def test_nested_key_is_reachable_when_parent_has_no_hit(self) -> None:
        self.assertEqual(self._scan_depth(["deepprobe"]), ["DeepProbe"])

    def test_installed_key_subtree_is_not_reported(self) -> None:
        scanner = Scanner(ScanOptions(keywords=["pycharm"]))
        scanner._index = _AppIndex([], [("pycharm", InstalledApp("PyCharm"))], [])
        with patch.object(registry, "SOFTWARE_ROOTS", [(Hive.HKLM, r"SOFTWARE")]), patch.object(
            registry, "list_subkeys", side_effect=lambda hive, path: (
                ["JetBrains"] if path == r"SOFTWARE" else (["PyCharm"] if path == r"SOFTWARE\JetBrains" else ["262.1"])
            )
        ):
            scanner._scan_registry()
        self.assertEqual(list(scanner._findings.values()), [])


class TaskBackupEncodingTests(unittest.TestCase):
    """计划任务备份须是合法 XML，可直接用于恢复。"""

    @staticmethod
    def _export(payload: bytes) -> str:
        class Proc:
            returncode = 0
            stdout = payload

        with tempfile.TemporaryDirectory(prefix="uc_task_") as base:
            dest = Path(base) / "task.xml"
            with patch("uninstall_cleaner.remover.subprocess.run", return_value=Proc()):
                ok, message = Remover._export_task("demo", dest)
            assert ok, message
            return dest.read_bytes().decode("utf-16")

    def test_local_encoded_output_is_rewritten_as_utf16(self) -> None:
        xml = (
            '<?xml version="1.0" encoding="UTF-16"?>\r\n<Task version="1.2">'
            "<Description>中文任务</Description></Task>"
        )
        try:
            payload = xml.encode("mbcs")
        except UnicodeEncodeError:
            self.skipTest("当前 ANSI 代码页无法表示中文")
        text = self._export(payload)
        self.assertIn("中文任务", text)
        self.assertIn('encoding="UTF-16"', text)

    def test_ascii_only_output_is_not_misread_as_utf16(self) -> None:
        payload = b'<?xml version="1.0" encoding="UTF-16"?><Task><URI>abc</URI></Task>'
        text = self._export(payload)
        self.assertIn("<URI>abc</URI>", text)

    def test_utf16_output_with_bom_is_kept(self) -> None:
        payload = '<Task><Description>中文任务</Description></Task>'.encode("utf-16")
        text = self._export(payload)
        self.assertIn("中文任务", text)


class InstallLocationTests(unittest.TestCase):
    def test_broad_install_location_is_ignored(self) -> None:
        program_files = paths.env_path("ProgramFiles")
        if not program_files:
            self.skipTest("ProgramFiles is not set")
        app = InstalledApp(display_name="Demo", install_location=program_files)
        scanner = Scanner(ScanOptions())
        index = scanner._build_index([app])
        self.assertEqual(index.locations, [])

    def test_ancestor_of_user_profile_is_ignored(self) -> None:
        user_profile = paths.env_path("USERPROFILE")
        if not user_profile:
            self.skipTest("USERPROFILE is not set")
        app = InstalledApp(display_name="Demo", install_location=os.path.dirname(user_profile))
        self.assertEqual(Scanner(ScanOptions())._build_index([app]).locations, [])

    def test_system_component_is_ignored(self) -> None:
        program_files = paths.env_path("ProgramFiles")
        if not program_files:
            self.skipTest("ProgramFiles is not set")
        app = InstalledApp(
            display_name="Demo", install_location=os.path.join(program_files, "Common Files")
        )
        self.assertEqual(Scanner(ScanOptions())._build_index([app]).locations, [])

    def test_system_root_subdirectory_is_ignored(self) -> None:
        system_root = paths.env_path("SystemRoot")
        if not system_root:
            self.skipTest("SystemRoot is not set")
        app = InstalledApp(
            display_name="Demo", install_location=os.path.join(system_root, "System32")
        )
        self.assertEqual(Scanner(ScanOptions())._build_index([app]).locations, [])

    def test_app_subdirectory_is_kept(self) -> None:
        program_files = paths.env_path("ProgramFiles")
        if not program_files:
            self.skipTest("ProgramFiles is not set")
        location = os.path.join(program_files, "Vendor", "App")
        app = InstalledApp(display_name="Demo", install_location=location)
        index = Scanner(ScanOptions())._build_index([app])
        self.assertEqual(len(index.locations), 1)


class DirectorySizeTests(unittest.TestCase):
    def test_cancel_stops_walk(self) -> None:
        cancel = threading.Event()
        cancel.set()
        with tempfile.TemporaryDirectory(prefix="uc_size_") as base:
            Path(base, "file.bin").write_bytes(b"x" * 32)
            size, count, truncated = paths.dir_size(base, cancel=cancel)
        self.assertEqual(size, 0)
        self.assertEqual(count, 0)
        self.assertTrue(truncated)


class RemoverTests(unittest.TestCase):
    def test_validate_returns_finding_and_reason(self) -> None:
        finding = Finding(
            category=Category.SHORTCUT,
            name="gone",
            location=str(Path(tempfile.gettempdir()) / "uc_missing_test.lnk"),
            risk=Risk.LOW,
            action=ActionKind.RECYCLE_FILE,
        )
        problems = Remover().validate([finding])
        self.assertEqual(len(problems), 1)
        self.assertIs(problems[0][0], finding)
        self.assertIn("路径已不存在", problems[0][1])

    def test_recycle_temp_file_marks_status(self) -> None:
        handle, path = tempfile.mkstemp(prefix="uc_remove_test_", suffix=".txt")
        os.close(handle)
        if not Remover.recycle_supported(path):
            os.remove(path)
            self.skipTest("temp volume has no recycle bin")
        finding = Finding(
            category=Category.SHORTCUT,
            name="temp",
            location=path,
            risk=Risk.LOW,
            action=ActionKind.RECYCLE_FILE,
        )
        summary = Remover().remove([finding])
        self.assertEqual(summary.succeeded, 1)
        self.assertEqual(summary.failed, 0)
        self.assertEqual(finding.status, "已删除")
        self.assertFalse(os.path.exists(path))

    def test_partial_delete_marks_partial_status(self) -> None:
        finding = Finding(
            category=Category.INSTALL_DIR,
            name="partial",
            location=str(Path(tempfile.gettempdir()) / "uc_partial_test"),
            risk=Risk.LOW,
            action=ActionKind.RECYCLE_FILE,
        )
        with patch(
            "uninstall_cleaner.remover.recycle_path",
            return_value=(False, "部分删除：原路径已不存在，请检查回收站"),
        ):
            summary = Remover().remove([finding])
        self.assertEqual(summary.failed, 1)
        self.assertEqual(finding.status, "部分删除")
        self.assertTrue(finding.deletable)

    def test_pending_service_is_not_deletable(self) -> None:
        finding = Finding(
            category=Category.SERVICE,
            name="demo",
            location=r"SYSTEM\CurrentControlSet\Services\demo",
            risk=Risk.HIGH,
            action=ActionKind.DELETE_SERVICE,
            service_name="demo",
        )
        with patch(
            "uninstall_cleaner.remover.registry.delete_service",
            return_value=(True, "已标记删除，重启后生效"),
        ):
            ok, _ = Remover()._delete(finding)
        self.assertTrue(ok)
        self.assertEqual(finding.status, "待重启生效")
        self.assertFalse(finding.deletable)


class ServiceDeleteTests(unittest.TestCase):
    def test_pending_delete_returns_pending(self) -> None:
        proc = subprocess.CompletedProcess(
            args=["sc.exe"],
            returncode=1,
            stdout="",
            stderr="[SC] DeleteService FAILED 1072:",
        )
        with patch(
            "uninstall_cleaner.registry.stop_service", return_value=(True, "")
        ), patch("uninstall_cleaner.registry._run_sc", return_value=proc):
            ok, message = registry.delete_service("uc_demo")
        self.assertTrue(ok)
        self.assertEqual(message, registry.SERVICE_PENDING)

    def test_missing_service_is_treated_as_success(self) -> None:
        proc = subprocess.CompletedProcess(
            args=["sc.exe"],
            returncode=1,
            stdout="",
            stderr="[SC] OpenService FAILED 1060:",
        )
        with patch(
            "uninstall_cleaner.registry.stop_service", return_value=(True, "")
        ), patch("uninstall_cleaner.registry._run_sc", return_value=proc):
            ok, message = registry.delete_service("uc_demo")
        self.assertTrue(ok)
        self.assertEqual(message, "")


class ServiceScanTests(unittest.TestCase):
    def test_driver_service_is_protected(self) -> None:
        entry = registry.ServiceEntry(
            name="uc_probe",
            display_name="uc_probe",
            image_path=r"C:\uc_missing_driver.sys",
            service_type=0x01,
        )
        scanner = Scanner(ScanOptions())
        with patch("uninstall_cleaner.scanner.registry.services", return_value=[entry]):
            scanner._scan_services()
        findings = list(scanner._findings.values())
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0].protected)
        self.assertIn("驱动服务", findings[0].protected_reason)


class RemoveBatchTests(unittest.TestCase):
    @staticmethod
    def _findings() -> list[Finding]:
        return [
            Finding(
                Category.REGISTRY,
                "uc_a",
                r"HKCU\Software\uc_a",
                Risk.LOW,
                ActionKind.DELETE_REG_KEY,
                hive=Hive.HKCU,
                reg_path=r"Software\uc_a",
            ),
            Finding(
                Category.REGISTRY,
                "uc_b",
                r"HKCU\Software\uc_b",
                Risk.LOW,
                ActionKind.DELETE_REG_KEY,
                hive=Hive.HKCU,
                reg_path=r"Software\uc_b",
            ),
        ]

    def test_one_exception_does_not_abort_batch_and_manifest_is_written(self) -> None:
        findings = self._findings()
        first = findings[0]

        def fake_backup(remover, finding, target, index):
            if finding is first:
                raise RuntimeError("boom")
            return "", True, ""

        with tempfile.TemporaryDirectory(prefix="uc_batch_") as base:
            backup = Path(base) / "backup"
            with patch.object(Remover, "_backup", new=fake_backup), patch(
                "uninstall_cleaner.remover.registry.delete_key", return_value=(True, "")
            ):
                summary = Remover().remove(findings, str(backup))
            manifest = json.loads((backup / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(summary.failed, 1)
            self.assertEqual(summary.succeeded, 1)
            self.assertEqual(len(manifest["items"]), 2)
            self.assertFalse((backup / "manifest.json.tmp").exists())


class PermanentDeleteTests(unittest.TestCase):
    @staticmethod
    def _finding() -> Finding:
        return Finding(
            Category.INSTALL_DIR,
            "remote",
            r"Z:\uc_probe",
            Risk.LOW,
            ActionKind.RECYCLE_FILE,
        )

    def test_non_fixed_without_confirmation_is_rejected(self) -> None:
        with patch("uninstall_cleaner.remover.recycle_supported", return_value=False):
            ok, message = Remover()._delete(self._finding())
        self.assertFalse(ok)
        self.assertIn("不支持回收站", message)

    def test_permanent_delete_is_counted(self) -> None:
        finding = self._finding()
        with patch(
            "uninstall_cleaner.remover.recycle_supported", return_value=False
        ), patch("uninstall_cleaner.remover.recycle_path", return_value=(True, "")) as recycle:
            summary = Remover().remove([finding], allow_permanent=True)
        self.assertEqual(summary.succeeded, 1)
        self.assertEqual(summary.permanent, 1)
        recycle.assert_called_once_with(finding.location, permanent=True)


class RegistryValueBackupTests(unittest.TestCase):
    def test_only_target_value_is_kept(self) -> None:
        sample = (
            "Windows Registry Editor Version 5.00\r\n\r\n"
            "[HKEY_CURRENT_USER\\Software\\UC]\r\n"
            '"Keep"=hex:01,02,\\\r\n'
            "  03,04\r\n"
            '"Other"="x"\r\n\r\n'
            "[HKEY_CURRENT_USER\\Software\\UC\\Sub]\r\n"
            '"Keep"="fake"\r\n'
        )
        with tempfile.TemporaryDirectory(prefix="uc_value_") as base:
            dest = Path(base) / "value.reg"

            def fake_export(hive, path, target):
                Path(target).write_bytes(sample.encode("utf-16"))
                return True, target

            with patch("uninstall_cleaner.registry.export_key", side_effect=fake_export):
                ok, message = registry.export_value(
                    Hive.HKCU, r"Software\UC", "Keep", str(dest)
                )
            text = dest.read_text(encoding="utf-16")
        self.assertTrue(ok, message)
        self.assertIn('"Keep"=hex:01,02,', text)
        self.assertIn("  03,04", text)
        self.assertNotIn('"Other"', text)
        self.assertNotIn(r"Software\UC\Sub", text)


class RecyclePolicyTests(unittest.TestCase):
    def tearDown(self) -> None:
        registry.recycle_disabled.cache_clear()

    def test_policy_disables_recycle(self) -> None:
        class FakeKey:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        registry.recycle_disabled.cache_clear()
        with patch(
            "uninstall_cleaner.registry.winreg.OpenKey", return_value=FakeKey()
        ), patch(
            "uninstall_cleaner.registry.winreg.QueryValueEx", return_value=(1, 4)
        ):
            self.assertTrue(registry.recycle_disabled())
            self.assertFalse(Remover.recycle_supported(r"C:\Windows"))

    def test_policy_absent(self) -> None:
        registry.recycle_disabled.cache_clear()
        with patch("uninstall_cleaner.registry.winreg.OpenKey", side_effect=OSError):
            self.assertFalse(registry.recycle_disabled())


class DeleteSelectionTests(unittest.TestCase):
    def test_hidden_checked_rows_are_not_selected(self) -> None:
        from uninstall_cleaner.ui import App

        visible = Finding(
            Category.INSTALL_DIR,
            "visible",
            r"C:\uc_visible",
            Risk.LOW,
            ActionKind.RECYCLE_FILE,
        )
        hidden = Finding(
            Category.INSTALL_DIR,
            "hidden",
            r"C:\uc_hidden",
            Risk.HIGH,
            ActionKind.RECYCLE_FILE,
        )

        class Widget:
            def configure(self, **kwargs):
                pass

        class Variable:
            def set(self, value):
                pass

        class RemoverFake:
            def validate(self, findings):
                return []

            def recycle_supported(self, path):
                return True

        captured = {}

        class ThreadFake:
            def __init__(self, target=None, args=(), daemon=False, **kwargs):
                captured["args"] = args

            def start(self):
                pass

        fake = type("Fake", (), {})()
        fake.scanner = None
        fake.removing = False
        fake.findings = [visible, hidden]
        fake.checked = {visible.key, hidden.key}
        fake.remover = RemoverFake()
        fake._visible_findings = lambda: [visible]
        fake._ask_backup_parent = lambda selected: ""
        fake._remove_worker = lambda *args: None
        fake.delete_btn = Widget()
        fake.scan_btn = Widget()
        fake.back_btn = Widget()
        fake.status_var = Variable()
        fake._refresh = lambda: None
        fake.backup_parent = ""

        with patch("uninstall_cleaner.ui.messagebox.askyesno", return_value=True), patch(
            "uninstall_cleaner.ui.threading.Thread", ThreadFake
        ):
            App._delete_checked(fake)
        self.assertEqual(App._checked_count(fake), 1)
        self.assertEqual(list(captured["args"][0]), [visible])


if __name__ == "__main__":
    unittest.main()
