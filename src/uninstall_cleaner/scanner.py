"""扫描引擎：目录、注册表、卸载登记、启动项与关键词匹配。"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

from . import paths, registry
from .models import (
    ActionKind,
    Category,
    Finding,
    Hive,
    InstalledApp,
    Risk,
    RISK_ORDER,
    ScanOptions,
)

CREATE_NO_WINDOW = 0x08000000

GUID_RE = re.compile(
    r"^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$",
    re.IGNORECASE,
)

# 部署与维护目录名：安装位置或卸载器所在目录，不作为程序归属依据
DEPLOY_DIR_WORDS = (
    "unins",
    "uninstall",
    "setup",
    "install",
    "msiexec",
    "update",
    "updater",
    "crash",
    "helper",
)

# 注册表子键最大检索深度：从 SOFTWARE 根算起
MAX_REG_DEPTH = 5

# 目录下钻最大层数：从扫描根下的一级目录算起
MAX_SCAN_DEPTH = 3

# 应用内部子目录名：只承载主程序组件，不单独作为残留项上报
GENERIC_CHILD_DIRS = {
    "bin",
    "lib",
    "lib64",
    "plugins",
    "plugin",
    "resources",
    "assets",
    "data",
    "docs",
    "runtime",
    "modules",
    "locales",
    "translations",
    "x86",
    "x64",
    "win32",
    "win64",
}


def normalize_name(text: str) -> str:
    cleaned = re.sub(r"[^0-9a-z\u4e00-\u9fff]+", " ", (text or "").lower())
    return re.sub(r"\s+", " ", cleaned).strip()


def _deploy_dir(normalized: str) -> bool:
    """安装器与卸载器所在目录名，不作为程序归属或主程序名。"""
    return any(word in normalized for word in DEPLOY_DIR_WORDS)


def _ancestors(location: str) -> list[str]:
    """由深到浅列出祖先目录，止于磁盘根。"""
    result: list[str] = []
    current = os.path.normpath(location)
    while True:
        parent = os.path.dirname(current)
        if not parent or parent == current:
            return result
        result.append(parent)
        current = parent


@dataclass
class _AppIndex:
    apps: list[InstalledApp]
    names: list[tuple[str, InstalledApp]]
    locations: list[tuple[str, InstalledApp]]
    # 仍在使用中的厂商：注册表厂商键下仍有程序在装，其数据目录不整体上报
    live_vendors: dict[str, InstalledApp] = field(default_factory=dict)
    # 系统仍在引用的目录（PATH 与 MSI 组件登记）：不作为可删残留
    references: list[str] = field(default_factory=list)
    # 主程序文件名：仅用于匹配点目录（.vscode 对应 Code.exe）
    stems: list[tuple[str, InstalledApp]] = field(default_factory=list)
    # PATH 目录中可执行的命令名：其同名数据目录属于在用工具（npm 全局包等）
    commands: set[str] = field(default_factory=set)


def _broad_install_location(location: str, roots: set[str]) -> bool:
    """判断安装位置是否过宽：磁盘根、系统根、扫描根的祖先与系统共用目录。"""
    if not location:
        return True
    _, tail = os.path.splitdrive(location)
    if tail in ("", os.sep):
        return True
    if location in roots:
        return True
    if any(paths.is_under(root, location) for root in roots):
        return True
    windir = paths.norm(paths.env_path("SystemRoot"))
    if windir and paths.is_under(location, windir):
        return True
    parts = [part for part in location.split(os.sep) if part]
    return any(paths.is_system_name(part) for part in parts[1:])


class Scanner:
    def __init__(self, options: ScanOptions, progress=None, log=None):
        self.options = options
        self.keywords = [k.strip().lower() for k in options.keywords if k.strip()]
        self._progress_cb = progress or (lambda phase, detail, count: None)
        self._log_cb = log or (lambda message: None)
        self._cancel = threading.Event()
        self._findings: dict[str, Finding] = {}
        self._reported_reg_keys: list[str] = []
        self._index = _AppIndex([], [], [], [])

    def cancel(self) -> None:
        self._cancel.set()

    def _progress(self, phase: str, detail: str, count: int) -> None:
        if self._cancel.is_set():
            return
        self._progress_cb(phase, detail, count)

    @property
    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def scan(self) -> list[Finding]:
        self._progress("准备", "读取已安装程序清单", 0)
        self._index = self._build_index(registry.installed_apps())
        self._log_cb(f"已读取 {len(self._index.apps)} 个已安装程序")

        if self.options.detect_orphan:
            self._progress("卸载登记项", "检查卸载信息指向的路径", len(self._findings))
            self._scan_uninstall_entries()
        if self.options.scan_dirs:
            self._progress("目录", "扫描安装目录与用户数据目录", len(self._findings))
            self._scan_directories()
        if self.options.scan_registry:
            self._progress("注册表", "扫描软件注册表键", len(self._findings))
            self._scan_registry()
        if self.options.scan_startup:
            self._progress("启动项", "检查启动命令", len(self._findings))
            self._scan_run_keys()
            self._progress("服务", "检查服务映像路径", len(self._findings))
            self._scan_services()
            self._progress("计划任务", "检查计划任务命令", len(self._findings))
            self._scan_tasks()
            self._progress("快捷方式", "检查快捷方式目标", len(self._findings))
            self._scan_shortcuts()

        self._compute_sizes()
        result = list(self._findings.values())
        result.sort(key=lambda f: (RISK_ORDER[f.risk], f.category.value, f.name.lower()))
        self._progress("完成", f"共发现 {len(result)} 项", len(result))
        return result

    # ---------- 基础判定 ----------

    def _build_index(self, apps: list[InstalledApp]) -> _AppIndex:
        names: list[tuple[str, InstalledApp]] = []
        locations: list[tuple[str, InstalledApp]] = []
        broad_roots = {paths.norm(path) for path, _ in paths.scan_roots()} | set(
            paths.critical_roots()
        )
        for app in apps:
            name = normalize_name(app.display_name)
            if len(name) >= 2:
                names.append((name, app))
            for location in self._app_locations(app):
                if _broad_install_location(location, broad_roots):
                    continue
                locations.append((location, app))
                alias = normalize_name(os.path.basename(location))
                if len(alias) >= 4 and alias not in GENERIC_CHILD_DIRS and not _deploy_dir(alias):
                    names.append((alias, app))
        locations.extend(self._msi_locations(apps, broad_roots))
        references = registry.msi_folders() + registry.path_entries()
        return _AppIndex(
            apps,
            names,
            locations,
            self._live_vendors(apps),
            references,
            self._app_stems(apps),
            self._path_commands(registry.path_entries()),
        )

    @staticmethod
    def _path_commands(entries: list[str]) -> set[str]:
        """PATH 目录中的可执行命令名：其同名数据目录属于在用工具。"""
        commands: set[str] = set()
        for entry in entries:
            try:
                files = list(os.scandir(entry))
            except (OSError, PermissionError):
                continue
            for file in files:
                try:
                    if not file.is_file(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                stem = os.path.splitext(file.name)[1].lower()
                if stem not in registry.EXE_EXTENSIONS:
                    continue
                normalized = normalize_name(os.path.splitext(file.name)[0])
                if len(normalized) >= 3:
                    commands.add(normalized)
        return commands

    @staticmethod
    def _app_stems(apps: list[InstalledApp]) -> list[tuple[str, InstalledApp]]:
        """主程序文件名：仅用于点目录归属（`.vscode` 对应 Code.exe）。"""
        stems: list[tuple[str, InstalledApp]] = []
        for app in apps:
            raw = (app.display_icon or "").strip().strip('"')
            # 图标值常带 ",0" 索引且未加引号，split_command 会把它截在小数点处
            raw = re.sub(r",-?\d+$", "", raw).strip().strip('"')
            target, _ = registry.resolve_command(raw)
            if not target or not os.path.isabs(target) or not os.path.splitext(target)[1]:
                continue
            normalized = normalize_name(os.path.splitext(os.path.basename(target))[0])
            if len(normalized) < 4 or normalized in GENERIC_CHILD_DIRS or _deploy_dir(normalized):
                continue
            stems.append((normalized, app))
        return stems

    @staticmethod
    def _msi_locations(
        apps: list[InstalledApp], broad_roots: set[str]
    ) -> list[tuple[str, InstalledApp]]:
        """MSI 安装目录登记表：为未登记 InstallLocation 的程序补出安装位置。

        登记表按组件逐级记录目录，只取能对上已安装程序名的顶层目录。
        """
        registered = registry.msi_folders()
        if not registered:
            return []
        result: list[tuple[str, InstalledApp]] = []
        # 安装目录名与显示名常带不同分隔符（Node.js 与 nodejs），比对时忽略分隔符
        by_name = {
            normalize_name(app.display_name).replace(" ", ""): app
            for app in apps
            if len(normalize_name(app.display_name)) >= 3
        }
        for folder in registered:
            name = normalize_name(os.path.basename(folder)).replace(" ", "")
            app = by_name.get(name)
            if app is None or _broad_install_location(folder, broad_roots):
                continue
            result.append((folder, app))
        return result

    @staticmethod
    def _live_vendors(apps: list[InstalledApp]) -> dict[str, InstalledApp]:
        """注册表厂商键下仍有已安装程序的厂商名：该厂商的数据目录不整体上报。

        微信的数据目录名为 xwechat、QQ 的为 QQNT，与安装目录不同名；
        厂商键名既可能对上显示名（QQ），也可能只对上安装目录（Weixin），两者都要认。
        """
        names = {normalize_name(app.display_name) for app in apps}
        for app in apps:
            for location in Scanner._app_locations(app):
                alias = normalize_name(os.path.basename(location.rstrip("\\/")))
                if len(alias) >= 3:
                    names.add(alias)

        def owns(child: str) -> bool:
            key = normalize_name(child)
            if not key:
                return False
            if key in names:
                return True
            if len(key) < 4:
                return False
            # 子键常只写产品名（PyCharm），安装目录常带版本（pycharm 2026 2 1）
            for name in names:
                if name.split(" ", 1)[0] == key:
                    return True
                if name.startswith(key + " ") and name[len(key) + 1:][:1].isdigit():
                    return True
            return False

        vendors: dict[str, InstalledApp] = {}
        for hive, base in registry.SOFTWARE_ROOTS:
            for vendor in registry.list_subkeys(hive, base):
                key = normalize_name(vendor)
                if not key or key in vendors or vendor.lower() in paths.SYSTEM_REG_KEYS:
                    continue
                for child in registry.list_subkeys(hive, f"{base}\\{vendor}"):
                    if owns(child):
                        vendors[key] = InstalledApp(vendor)
                        break
        return vendors

    @staticmethod
    def _app_locations(app: InstalledApp) -> list[str]:
        """归属判定用的安装目录：InstallLocation，以及卸载命令与图标所在目录。

        未登记 InstallLocation 的程序（如 QQ）只能靠卸载命令与图标路径定位。
        """
        candidates = [app.install_location]
        for command in (app.uninstall_string, app.display_icon):
            target, _ = registry.resolve_command(command)
            if target and os.path.isabs(target):
                candidates.append(os.path.dirname(target))
        result: list[str] = []
        for candidate in candidates:
            if not candidate:
                continue
            location = paths.norm(candidate).rstrip("\\/")
            if location and location not in result:
                result.append(location)
        return result

    def _match_app(self, name: str, path: str = "") -> InstalledApp | None:
        candidate = normalize_name(name)
        if path:
            normalized_path = paths.norm(path).rstrip("\\/")
            for location, app in self._index.locations:
                if normalized_path == location or normalized_path.startswith(location + os.sep):
                    return app
        if candidate:
            for app_name, app in self._index.names:
                if candidate == app_name:
                    return app
        if len(candidate) >= 3:
            padded = f" {candidate} "
            for app_name, app in self._index.names:
                # 只认目录名包含完整程序名：code、install 这类通用词不能反过来吞并程序名
                if len(app_name) >= 3 and f" {app_name} " in padded:
                    return app
                # 程序名首词即目录名（android 对应 Android Studio、pycharm 对应 PyCharm 2026.2.1）
                if app_name.split(" ", 1)[0] == candidate:
                    return app
                # 多词目录名可以只对应程序名的一段（Visual Studio Code 与 Microsoft Visual Studio Code）
                if len(candidate.split()) >= 2 and len(app_name) >= 3 and f" {candidate} " in f" {app_name} ":
                    return app
            stripped = candidate.replace(" ", "")
            for app_name, app in self._index.names:
                # 程序名与目录名首尾相接（@zcodedesktop-updater）
                joined = app_name.replace(" ", "")
                if len(joined) >= 5 and (stripped.startswith(joined) or stripped.endswith(joined)):
                    return app
                # 程序名首词加版本号（PyCharm2026.2 对应 PyCharm 2026.2.3）
                head = app_name.split(" ", 1)[0]
                if len(head) >= 4 and stripped.startswith(head):
                    rest = stripped[len(head):]
                    if rest and rest[0].isdigit():
                        return app
        if name.startswith("."):
            # 点目录常以主程序名命名（.vscode 对应 Code.exe）；宁可漏报也不误删
            stripped = candidate.replace(" ", "")
            for stem, app in self._index.stems:
                if stem in stripped:
                    return app
        # 目录名与主程序文件名完全相等（Code 对应 Code.exe）；不做子串匹配，避免 code 命中 zcode
        joined = candidate.replace(" ", "")
        for stem, app in self._index.stems:
            if stem.replace(" ", "") == joined:
                return app
        return None

    def _is_live_command(self, name: str) -> bool:
        """该名称是否属于 PATH 上仍可执行的命令：其同名数据目录属于在用工具。

        `npm-cache` 这类命令名加后缀的目录按首段归属，避免把工具链缓存当残留。
        """
        if not self._index.commands:
            return False
        normalized = normalize_name(name)
        if not normalized:
            return False
        if normalized.replace(" ", "") in self._index.commands:
            return True
        return normalized.split(" ")[0] in self._index.commands

    def _enclosing_live_tool(self, path: str) -> str:
        """目录若位于在用工具的数据目录之内，返回该工具名。"""
        for part in _ancestors(path):
            name = os.path.basename(part).strip(".")
            if name and self._is_live_command(name):
                return name
        return ""

    def _owned_by_ancestor(self, path: str) -> InstalledApp | None:
        """目录的某一级祖先属于已安装程序时返回该程序。"""
        for part in _ancestors(path):
            name = os.path.basename(part)
            if not name:
                continue
            app = self._match_app(name, part)
            if app is not None:
                return app
        return None

    def _keyword_hits(self, *texts: str) -> list[str]:
        if not self.keywords:
            return []
        blob = "\n".join(t for t in texts if t).lower()
        return [kw for kw in self.keywords if kw in blob]

    def _accept(self, finding: Finding, *texts: str) -> bool:
        hits = self._keyword_hits(*texts)
        if self.keywords and not hits:
            return False
        finding.keywords = hits
        self._add(finding)
        return True

    def _add(self, finding: Finding) -> None:
        key = finding.key
        existing = self._findings.get(key)
        if existing is None:
            self._findings[key] = finding
            return
        for reason in finding.reasons:
            if reason not in existing.reasons:
                existing.reasons.append(reason)
        for keyword in finding.keywords:
            if keyword not in existing.keywords:
                existing.keywords.append(keyword)
        if RISK_ORDER[finding.risk] < RISK_ORDER[existing.risk]:
            existing.risk = finding.risk
        if finding.protected:
            existing.protected = True
            existing.protected_reason = existing.protected_reason or finding.protected_reason

    # ---------- 卸载登记项 ----------

    def _scan_uninstall_entries(self) -> None:
        for app in self._index.apps:
            if self.cancelled:
                return
            reasons: list[str] = []
            risk = Risk.LOW
            install_location = os.path.expandvars(app.install_location.strip().strip('"'))
            if install_location and not os.path.isdir(install_location):
                reasons.append(f"安装目录不存在：{install_location}")
                risk = Risk.MEDIUM
            if app.uninstall_string:
                target, exists = registry.resolve_command(app.uninstall_string)
                if exists is False:
                    reasons.append(f"卸载程序不存在：{target}")
                    risk = Risk.HIGH
                elif exists is None and not registry.is_msi(app.uninstall_string):
                    reasons.append(f"卸载命令无法校验：{app.uninstall_string}")
                    risk = Risk.MEDIUM
            if app.display_icon:
                icon_target, icon_exists = registry.resolve_command(app.display_icon)
                if icon_exists is False:
                    reasons.append(f"图标路径不存在：{icon_target}")
            if not reasons:
                continue
            finding = Finding(
                category=Category.UNINSTALL_ENTRY,
                name=app.display_name,
                location=registry.full_key(app.hive, app.key_path),
                risk=risk,
                action=ActionKind.DELETE_REG_KEY,
                reasons=reasons,
                hive=app.hive,
                reg_path=app.key_path,
            )
            self._accept(finding, app.display_name, app.publisher, app.key_path, install_location)
            self._progress("卸载登记项", app.display_name, len(self._findings))

    # ---------- 目录 ----------

    def _scan_directories(self) -> None:
        for root, category in paths.scan_roots():
            if self.cancelled:
                return
            self._scan_dir_root(root, category)
        for path in paths.profile_hidden_dirs():
            if self.cancelled:
                return
            self._consider_dir(path, Category.USER_DATA, expand_container=False)
        if self.options.scan_drive_roots:
            for drive in paths.drive_roots():
                if self.cancelled:
                    return
                self._scan_dir_root(drive, Category.INSTALL_DIR, drive_root=True)

    def _scan_dir_root(self, root: str, category: Category, drive_root: bool = False) -> None:
        try:
            entries = list(os.scandir(root))
        except (OSError, PermissionError):
            return
        for entry in entries:
            if self.cancelled:
                return
            if paths.is_reparse(entry):
                continue
            try:
                if not entry.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            if drive_root and paths.skip_root_child(entry.path):
                continue
            self._consider_dir(entry.path, category, expand_container=True)

    def _consider_dir(
        self,
        path: str,
        category: Category,
        expand_container: bool,
        depth: int = 0,
        convert_container: bool = True,
    ) -> bool:
        """判定单个目录，返回是否已上报。

        expand_container 决定本层是否继续展开；convert_container 只允许容器分支继续递归，
        逐层下钻分支不传递，避免把普通目录当作容器一路展开。
        """
        if paths.is_private_dir(path):
            return False
        name = os.path.basename(path.rstrip("\\/"))
        hits = self._keyword_hits(name, paths.strip_scan_prefix(path))
        app = self._match_app(name, path)
        # 位于在用工具目录之下的内容（npm-cache 下的 node_modules）随该工具一起保护
        tool = "" if app else self._enclosing_live_tool(path)
        guard = paths.protected_reason(path) or (f"位于在用工具目录之下：{tool}" if tool else "")
        owner_app = None if (app or guard) else self._owned_by_ancestor(path)
        if owner_app is not None:
            guard = f"位于已安装程序目录之下：{owner_app.display_name}"
        container = expand_container and app is None and not guard and self._is_container(path)
        owner = None if (app or guard) else self._owner_under(path)
        if container or (owner is not None and expand_container):
            # 容器或含已安装程序子目录的目录只按子目录判定，整条上报会卷入在用软件
            reported = False
            deeper = convert_container and depth < MAX_SCAN_DEPTH
            for child, _ in paths.iter_child_dirs(path, max_depth=1):
                reported = (
                    self._consider_dir(child, category, expand_container=deeper, depth=depth + 1)
                    or reported
                )
            if reported:
                return True
            if container:
                return False
        if not hits:
            # 卸载后的安装目录常已无主程序，容器判断不成立；只在安装目录内按层下钻，
            # 用户数据目录下多是工具可重建的缓存，逐层下钻会大量误报
            if (
                depth < MAX_SCAN_DEPTH
                and expand_container
                and convert_container
                and category == Category.INSTALL_DIR
                and app is None
                and not guard
            ):
                for child, _ in paths.iter_child_dirs(path, max_depth=1):
                    if os.path.basename(child).lower() in GENERIC_CHILD_DIRS:
                        continue
                    if paths.is_private_dir(child) or paths.protected_reason(child):
                        continue
                    self._consider_dir(
                        child, category, expand_container=True, depth=depth + 1, convert_container=False
                    )
            return False
        reasons: list[str] = []
        if app:
            risk = Risk.LOW
            reasons.append(f"关键词命中（{'、'.join(hits)}），但存在对应已安装程序：{app.display_name}")
            guard = guard or f"属于已安装程序：{app.display_name}"
        elif owner is not None:
            risk = Risk.LOW
            reasons.append(f"关键词命中：{'、'.join(hits)}")
            guard = guard or f"目录内含已安装程序：{owner.display_name}"
        elif self._live_vendor_of(path) is not None:
            vendor = self._live_vendor_of(path)
            risk = Risk.LOW
            reasons.append(f"关键词命中：{'、'.join(hits)}")
            guard = guard or f"该厂商仍有已安装程序：{vendor.display_name}"
        elif self._is_live_command(name):
            risk = Risk.LOW
            reasons.append(f"关键词命中：{'、'.join(hits)}")
            guard = guard or "系统 PATH 中仍有该命令，属于在用工具"
        elif self._referenced_by_system(path):
            risk = Risk.LOW
            reasons.append(f"关键词命中：{'、'.join(hits)}")
            guard = guard or "系统 PATH 或 MSI 组件仍在引用该目录"
        else:
            risk = Risk.MEDIUM
            reasons.append(f"关键词命中：{'、'.join(hits)}")
        if guard:
            reasons.append(f"受保护：{guard}")
        finding = Finding(
            category=category,
            name=name,
            location=path,
            risk=risk,
            action=ActionKind.RECYCLE_FILE,
            reasons=reasons,
            protected=bool(guard),
            protected_reason=guard,
            keywords=hits,
        )
        self._add(finding)
        self._progress("目录", path, len(self._findings))
        return True

    def _owner_under(self, path: str) -> InstalledApp | None:
        """返回该目录内已安装程序的归属：子目录的安装位置，或与子目录同名的程序。"""
        candidate = paths.norm(path).rstrip("\\/")
        if not candidate:
            return None
        prefix = candidate + os.sep
        for location, app in self._index.locations:
            if location.startswith(prefix):
                return app
        try:
            entries = list(os.scandir(candidate))
        except (OSError, PermissionError):
            return None
        for entry in entries:
            try:
                if not entry.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            owner = self._match_app(entry.name, entry.path)
            if owner is not None:
                return owner
        return None

    def _referenced_by_system(self, path: str) -> bool:
        """该目录是系统仍在引用的位置本身、其祖先或其子目录。

        PATH 条目与 MSI 组件登记都算引用：删除引用所在的目录或其中内容都会破坏在用工具链。
        """
        if not self._index.references:
            return False
        candidate = paths.norm(path).rstrip("\\/")
        if not candidate:
            return False
        prefix = candidate + os.sep
        for ref in self._index.references:
            if ref == candidate or ref.startswith(prefix) or candidate.startswith(ref + os.sep):
                return True
        return False

    def _live_vendor_of(self, path: str) -> InstalledApp | None:
        """该目录是否处于一个仍在使用中的厂商目录下。

        微信的数据目录名为 xwechat、QQ 的为 QQNT，与安装目录不同名；
        厂商键下仍有程序在装时，其数据目录整体删除会破坏在用配置。
        """
        if not self._index.live_vendors:
            return None
        candidate = paths.norm(path).rstrip("\\/")
        if not candidate:
            return None
        parts = [part for part in candidate.split(os.sep) if part]
        for part in parts:
            vendor = self._index.live_vendors.get(normalize_name(part))
            if vendor is not None:
                return vendor
        return None

    def _is_container(self, path: str) -> bool:
        """判断目录是否为厂商容器：容器展开到子目录，应用目录整条上报。"""
        dirs: list[os.DirEntry] = []
        top_exe = False
        try:
            entries = list(os.scandir(path))
        except (OSError, PermissionError):
            return False
        for entry in entries:
            if paths.is_reparse(entry):
                continue
            try:
                if entry.is_dir(follow_symlinks=False):
                    dirs.append(entry)
                elif entry.is_file(follow_symlinks=False) and entry.name.lower().endswith(".exe"):
                    top_exe = True
            except OSError:
                continue
        if not dirs:
            return False
        standalone = [
            entry for entry in dirs if entry.name.lower() not in GENERIC_CHILD_DIRS
        ]
        if not standalone:
            return False
        if any(self._match_app("", entry.path) for entry in dirs):
            return True
        exe_children = [
            entry
            for entry in standalone
            if paths.has_executable(entry.path, max_depth=3, max_entries=1000)
        ]
        if top_exe:
            return len(exe_children) >= 2
        return bool(exe_children)

    # ---------- 注册表 ----------

    def _scan_registry(self) -> None:
        for hive, base in registry.SOFTWARE_ROOTS:
            for name in registry.list_subkeys(hive, base):
                if self.cancelled:
                    return
                key = name.lower()
                if key in paths.SYSTEM_REG_KEYS:
                    continue
                self._walk_reg_key(hive, base, name, depth=1, max_depth=MAX_REG_DEPTH)

    def _walk_reg_key(self, hive: Hive, base: str, name: str, depth: int, max_depth: int) -> None:
        if self.cancelled:
            return
        sub_path = f"{base}\\{name}" if base else name
        full = registry.full_key(hive, sub_path)
        full_lower = full.lower()
        if any(full_lower == parent or full_lower.startswith(parent + "\\") for parent in self._reported_reg_keys):
            return
        hits = self._keyword_hits(name, paths.strip_scan_prefix(full))
        app = self._match_app(name)
        guard = name.lower() in paths.SYSTEM_REG_KEYS or bool(GUID_RE.match(name))
        if app is not None:
            # 该键属于已安装程序：其子树都不作为残留
            return
        if hits and not guard and self._key_has_owner(hive, sub_path):
            # 子键属于已安装程序：不整体上报，避免连带删除在用软件的配置
            hits = []
        if hits:
            reasons = [f"关键词命中：{'、'.join(hits)}"]
            if guard:
                reasons.append("受保护：系统或厂商共用注册表键")
            finding = Finding(
                category=Category.REGISTRY,
                name=name,
                location=full,
                risk=Risk.MEDIUM,
                action=ActionKind.DELETE_REG_KEY,
                reasons=reasons,
                protected=guard,
                protected_reason="系统或厂商共用注册表键" if guard else "",
                keywords=hits,
                hive=hive,
                reg_path=sub_path,
            )
            self._add(finding)
            self._reported_reg_keys.append(full.lower())
            self._progress("注册表", full, len(self._findings))
        if depth < max_depth and not guard:
            for child in registry.list_subkeys(hive, sub_path):
                if child.lower() in paths.SYSTEM_REG_KEYS:
                    continue
                self._walk_reg_key(hive, sub_path, child, depth + 1, max_depth)

    def _key_has_owner(self, hive: Hive, sub_path: str) -> bool:
        """判断该键的直接子键是否有对应的已安装程序。"""
        for child in registry.list_subkeys(hive, sub_path):
            if self._match_app(child) is not None:
                return True
        return False

    # ---------- 启动项 / 服务 / 任务 / 快捷方式 ----------

    def _scan_run_keys(self) -> None:
        for hive, path in registry.RUN_KEYS:
            if self.cancelled:
                return
            values = registry.read_values(hive, path)
            for name, command in values.items():
                target, exists = registry.resolve_command(command)
                if exists is not False:
                    continue
                finding = Finding(
                    category=Category.STARTUP,
                    name=name,
                    location=registry.full_key(hive, path),
                    risk=Risk.HIGH,
                    action=ActionKind.DELETE_REG_VALUE,
                    reasons=[f"启动命令指向的文件不存在：{target}"],
                    hive=hive,
                    reg_path=path,
                    value_name=name,
                    target=target,
                )
                self._accept(finding, name, command, target)
                self._progress("启动项", name, len(self._findings))

    def _scan_services(self) -> None:
        for service in registry.services():
            if self.cancelled:
                return
            target, exists = registry.resolve_command(service.image_path)
            if exists is not False:
                continue
            if target and target.lower().startswith(os.environ.get("SystemRoot", r"C:\Windows").lower()):
                continue
            protected = bool(service.service_type & 0x0B)
            reasons = [f"服务映像文件不存在：{target or service.image_path}"]
            if protected:
                reasons.append("受保护：驱动服务，默认不删除")
            finding = Finding(
                category=Category.SERVICE,
                name=service.display_name,
                location=f"{registry.SERVICES_KEY}\\{service.name}",
                risk=Risk.HIGH,
                action=ActionKind.DELETE_SERVICE,
                reasons=reasons,
                protected=protected,
                protected_reason="驱动服务，默认不删除" if protected else "",
                service_name=service.name,
                target=target,
            )
            self._accept(finding, service.display_name, service.name, service.image_path)
            self._progress("服务", service.name, len(self._findings))

    def _run_powershell(self, script: str) -> str:
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        try:
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
                creationflags=CREATE_NO_WINDOW,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            self._log_cb(f"PowerShell 调用失败：{exc}")
            return ""
        if proc.returncode != 0 and not proc.stdout.strip():
            detail = (proc.stderr or "").replace("\n", " ").strip()
            self._log_cb(f"PowerShell 返回码 {proc.returncode}：{detail[:200]}")
        return proc.stdout.strip()

    def _scan_tasks(self) -> None:
        script = (
            "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
            "$ProgressPreference='SilentlyContinue';"
            "$ErrorActionPreference='SilentlyContinue';"
            "Get-ScheduledTask | ForEach-Object {"
            "$t=$_;$a=@($t.Actions)[0];"
            "if($a){[PSCustomObject]@{TaskPath=$t.TaskPath;TaskName=$t.TaskName;"
            "Execute=[string]$a.Execute;Arguments=[string]$a.Arguments}}}"
            "|ConvertTo-Json -Compress"
        )
        raw = self._run_powershell(script)
        for item in self._parse_json_list(raw):
            if self.cancelled:
                return
            execute = (item.get("Execute") or "").strip()
            if not execute or "%" in os.path.expandvars(execute):
                continue
            command = execute
            if item.get("Arguments"):
                command = f'"{execute}" {item["Arguments"]}'
            target, exists = registry.resolve_command(command)
            if exists is not False:
                continue
            task_path = f"{item.get('TaskPath') or ''}{item.get('TaskName') or ''}"
            if task_path.lower().startswith("\\microsoft\\windows"):
                continue
            finding = Finding(
                category=Category.TASK,
                name=item.get("TaskName") or task_path,
                location=task_path,
                risk=Risk.HIGH,
                action=ActionKind.DELETE_TASK,
                reasons=[f"计划任务命令不存在：{target}"],
                task_path=task_path,
                target=target,
            )
            self._accept(finding, task_path, execute, target)
            self._progress("计划任务", task_path, len(self._findings))

    def _scan_shortcuts(self) -> None:
        roots = [
            paths.env_path("ProgramData") + r"\Microsoft\Windows\Start Menu\Programs",
            paths.env_path("APPDATA") + r"\Microsoft\Windows\Start Menu\Programs",
            paths.env_path("PUBLIC") + r"\Desktop",
            paths.env_path("USERPROFILE") + r"\Desktop",
        ]
        roots = [root for root in roots if os.path.isdir(root)]
        if not roots:
            return
        roots_expr = ",".join("'" + root.replace("'", "''") + "'" for root in roots)
        script = (
            "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
            "$ProgressPreference='SilentlyContinue';"
            "$ErrorActionPreference='SilentlyContinue';"
            f"$roots=@({roots_expr});"
            "$sh=New-Object -ComObject WScript.Shell;"
            "Get-ChildItem -LiteralPath $roots -Filter *.lnk -Recurse -ErrorAction SilentlyContinue"
            " | ForEach-Object {"
            "$s=$sh.CreateShortcut($_.FullName);"
            "if($s.TargetPath){[PSCustomObject]@{Path=$_.FullName;Target=$s.TargetPath;"
            "Arguments=[string]$s.Arguments}}}"
            "|ConvertTo-Json -Compress"
        )
        raw = self._run_powershell(script)
        for item in self._parse_json_list(raw):
            if self.cancelled:
                return
            target = os.path.expandvars((item.get("Target") or "").strip())
            if not target or "://" in target:
                continue
            if os.path.exists(target):
                continue
            lnk = item.get("Path") or ""
            finding = Finding(
                category=Category.SHORTCUT,
                name=os.path.splitext(os.path.basename(lnk))[0],
                location=lnk,
                risk=Risk.HIGH,
                action=ActionKind.RECYCLE_FILE,
                reasons=[f"快捷方式目标不存在：{target}"],
                target=target,
            )
            guard = paths.protected_reason(lnk)
            if guard:
                finding.protected = True
                finding.protected_reason = guard
                finding.risk = Risk.LOW
                finding.reasons.append(f"受保护：{guard}")
            self._accept(finding, lnk, target)
            self._progress("快捷方式", lnk, len(self._findings))

    @staticmethod
    def _parse_json_list(raw: str) -> list[dict]:
        if not raw:
            return []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return []
        if isinstance(data, dict):
            return [data]
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        return []

    # ---------- 体积统计 ----------

    def _compute_sizes(self) -> None:
        targets = [
            finding
            for finding in self._findings.values()
            if finding.action == ActionKind.RECYCLE_FILE and os.path.isdir(finding.location)
        ]
        if not targets:
            return
        self._progress("统计", f"统计 {len(targets)} 个目录的体积", len(self._findings))
        with ThreadPoolExecutor(max_workers=8) as executor:
            futures = {}
            for finding in targets:
                limit = 100_000 if finding.risk == Risk.LOW else 300_000
                futures[executor.submit(paths.dir_size, finding.location, limit, self._cancel)] = finding
            for future in as_completed(futures):
                if self.cancelled:
                    executor.shutdown(wait=False, cancel_futures=True)
                    return
                finding = futures[future]
                try:
                    size, count, truncated = future.result()
                except Exception as exc:  # noqa: BLE001
                    self._log_cb(f"统计失败：{finding.location}：{exc}")
                    continue
                finding.size = size
                if truncated and not self.cancelled:
                    finding.reasons.append(f"体积统计达到上限（已统计 {count} 个文件）")
                self._progress("统计", finding.location, len(self._findings))
