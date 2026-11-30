"""Static & structural validation tests for Phase 1D packaging & installer assets."""

from __future__ import annotations

import ast
import pathlib
import re
import sys
import unittest
import xml.etree.ElementTree as ET

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from kopied_core import version as kopied_version

VERSION_INFO_PATH = REPO_ROOT / "build" / "version_info.txt"
SPEC_PATH = REPO_ROOT / "build" / "Kopied.spec"
BUILD_PS1_PATH = REPO_ROOT / "build" / "build_installer.ps1"
ISS_PATH = REPO_ROOT / "installer" / "Kopied.iss"

TASK_NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"


def _extract_pascal_xml_function(iss_text: str, func_name: str, sample_app_dir: str) -> str:
    """Extract and evaluate the Pascal string-concatenated XML returned by func_name."""
    pattern = re.compile(
        rf"function\s+{re.escape(func_name)}\s*\([^)]*\)\s*:\s*String;.*?begin\s*(.*?)\s*end;",
        re.DOTALL,
    )
    match = pattern.search(iss_text)
    if not match:
        raise AssertionError(f"Pascal function {func_name} not found in {ISS_PATH}")
    body = match.group(1)
    result_match = re.search(r"Result\s*:=\s*(.*?);", body, re.DOTALL)
    if not result_match:
        raise AssertionError(f"Result assignment missing in {func_name}")
    expr = result_match.group(1)

    parts: list[str] = []
    # Tokenize Pascal single-quoted strings, #13#10 CRLF tokens, and SafeDir identifier
    token_re = re.compile(r"'((?:''|[^'])*)'|#13#10|\bSafeDir\b|\+")
    for tok in token_re.finditer(expr):
        text = tok.group(0)
        if text == "+" or text == "#13#10":
            if text == "#13#10":
                parts.append("\n")
        elif text == "SafeDir":
            parts.append(sample_app_dir)
        else:
            parts.append(tok.group(1).replace("''", "'"))
    return "".join(parts)


class TestPhase1DPackaging(unittest.TestCase):
    def test_kopied_spec_ast_and_structure(self) -> None:
        spec_src = SPEC_PATH.read_text(encoding="utf-8")
        tree = ast.parse(spec_src, filename=str(SPEC_PATH))

        call_names: list[str] = []
        assignments: dict[str, ast.Call] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                call_names.append(node.func.id)
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and isinstance(node.value, ast.Call)
            ):
                assignments[node.targets[0].id] = node.value

        self.assertNotIn("MERGE", call_names, "Broken PyInstaller MERGE() must not be used")
        self.assertIn("capture_a", assignments)
        self.assertIn("gui_a", assignments)
        self.assertIn("capture_exe", assignments)
        self.assertIn("gui_exe", assignments)
        self.assertIn("coll", assignments)

        capture_call = assignments["capture_a"]
        capture_kw = {kw.arg: ast.literal_eval(kw.value) for kw in capture_call.keywords if kw.arg}
        self.assertIn("PySide6", capture_kw["excludes"])
        self.assertIn("shiboken6", capture_kw["excludes"])
        self.assertEqual(
            ast.literal_eval(capture_call.args[0]),
            ["../src/kopied_capture/main.py"],
        )

        gui_call = assignments["gui_a"]
        gui_kw = {kw.arg: ast.literal_eval(kw.value) for kw in gui_call.keywords if kw.arg}
        self.assertEqual(
            ast.literal_eval(gui_call.args[0]),
            ["../src/kopied_gui/app.py"],
        )
        self.assertIn(("../assets/kopied.ico", "assets"), gui_kw["datas"])
        self.assertIn(("../assets/kopied-icon-preview.png", "assets"), gui_kw["datas"])

        exe_names: set[str] = set()
        for exe_var in ("capture_exe", "gui_exe"):
            exe_call = assignments[exe_var]
            exe_kw = {kw.arg: ast.literal_eval(kw.value) for kw in exe_call.keywords if kw.arg}
            self.assertIs(exe_kw["exclude_binaries"], True)
            self.assertIs(exe_kw["console"], False)
            self.assertIs(exe_kw["upx"], False)
            self.assertEqual(exe_kw["icon"], "../assets/kopied.ico")
            self.assertEqual(exe_kw["version"], "version_info.txt")
            exe_names.add(exe_kw["name"])
        self.assertEqual(exe_names, {"KopiedCapture", "Kopied"})

        coll_call = assignments["coll"]
        coll_kw = {kw.arg: ast.literal_eval(kw.value) for kw in coll_call.keywords if kw.arg}
        self.assertIs(coll_kw["upx"], False)
        self.assertEqual(coll_kw["name"], "Kopied")
        coll_arg_names = [a.id for a in coll_call.args if isinstance(a, ast.Name)]
        self.assertIn("capture_exe", coll_arg_names)
        self.assertIn("gui_exe", coll_arg_names)

    def test_kopied_iss_directives_and_code(self) -> None:
        iss_text = ISS_PATH.read_text(encoding="utf-8")

        self.assertNotIn("Global\\", iss_text, "ISS must never use Global\\ mutexes")
        self.assertIn(f"AppVersion={kopied_version.__version__}", iss_text)
        self.assertIn("PrivilegesRequired=lowest", iss_text)
        self.assertIn(r"DefaultDirName={localappdata}\Programs\Kopied", iss_text)
        self.assertIn(
            f"AppMutex={kopied_version.CAPTURE_MUTEX_NAME},{kopied_version.GUI_MUTEX_NAME}",
            iss_text,
        )
        self.assertIn(kopied_version.CAPTURE_MUTEX_NAME, iss_text)
        self.assertIn(kopied_version.GUI_MUTEX_NAME, iss_text)
        self.assertIn("CloseApplications=force", iss_text)
        self.assertIn("ArchitecturesAllowed=x64compatible", iss_text)
        self.assertIn("ArchitecturesInstallIn64BitMode=x64compatible", iss_text)

        self.assertIn("<Count>3</Count>", iss_text)
        for count_str in re.findall(r"<Count>(\d+)</Count>", iss_text):
            self.assertLessEqual(int(count_str), 255)
            self.assertNotEqual(int(count_str), 999)

        self.assertIn("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", iss_text)
        self.assertIn("<LogonType>InteractiveToken</LogonType>", iss_text)
        self.assertIn("<Delay>PT30S</Delay>", iss_text)
        self.assertIn("--watchdog-check", iss_text)
        self.assertIn("--export-backup", iss_text)

        # Verify Schedule.Service is invoked from ssPostInstall path
        self.assertRegex(
            iss_text,
            re.compile(
                r"procedure\s+CurStepChanged\s*\([^)]*\);.*?ssPostInstall.*?RegisterKopiedScheduledTasks",
                re.DOTALL,
            ),
        )
        self.assertIn("CreateOleObject('Schedule.Service')", iss_text)
        self.assertRegex(
            iss_text,
            re.compile(
                r"function\s+PrepareToInstall\s*\([^)]*\)\s*:\s*String;.*?StopKopiedProcessesAndTasks",
                re.DOTALL,
            ),
        )
        self.assertRegex(
            iss_text,
            re.compile(
                r"procedure\s+CurUninstallStepChanged\s*\([^)]*\);.*?usUninstall.*?StopKopiedProcessesAndTasks",
                re.DOTALL,
            ),
        )

    def test_embedded_task_scheduler_xml_valid(self) -> None:
        iss_text = ISS_PATH.read_text(encoding="utf-8")
        sample_dir = r"C:\Users\TestUser\AppData\Local\Programs\Kopied"

        capture_xml = _extract_pascal_xml_function(iss_text, "BuildKopiedCaptureTaskXml", sample_dir)
        watchdog_xml = _extract_pascal_xml_function(iss_text, "BuildKopiedWatchdogTaskXml", sample_dir)

        capture_root = ET.fromstring(capture_xml)
        self.assertEqual(capture_root.tag, f"{TASK_NS}Task")
        self.assertEqual(capture_root.attrib.get("version"), "1.2")
        self.assertEqual(
            capture_root.findtext(f".//{TASK_NS}LogonTrigger/{TASK_NS}Delay"),
            "PT30S",
        )
        self.assertEqual(
            capture_root.findtext(f".//{TASK_NS}Principal/{TASK_NS}LogonType"),
            "InteractiveToken",
        )
        self.assertEqual(
            capture_root.findtext(f".//{TASK_NS}Principal/{TASK_NS}RunLevel"),
            "LeastPrivilege",
        )
        self.assertEqual(
            capture_root.findtext(f".//{TASK_NS}Settings/{TASK_NS}ExecutionTimeLimit"),
            "PT0S",
        )
        self.assertEqual(
            capture_root.findtext(f".//{TASK_NS}RestartOnFailure/{TASK_NS}Count"),
            "3",
        )
        self.assertEqual(
            capture_root.findtext(f".//{TASK_NS}Exec/{TASK_NS}Command"),
            rf"{sample_dir}\KopiedCapture.exe",
        )

        watchdog_root = ET.fromstring(watchdog_xml)
        self.assertEqual(watchdog_root.tag, f"{TASK_NS}Task")
        self.assertEqual(watchdog_root.attrib.get("version"), "1.2")
        self.assertEqual(
            watchdog_root.findtext(f".//{TASK_NS}LogonTrigger/{TASK_NS}Delay"),
            "PT2M",
        )
        self.assertEqual(
            watchdog_root.findtext(f".//{TASK_NS}LogonTrigger/{TASK_NS}Repetition/{TASK_NS}Interval"),
            "PT5M",
        )
        self.assertEqual(
            watchdog_root.findtext(f".//{TASK_NS}Exec/{TASK_NS}Arguments"),
            "--watchdog-check",
        )
        self.assertEqual(
            watchdog_root.findtext(f".//{TASK_NS}Settings/{TASK_NS}ExecutionTimeLimit"),
            "PT2M",
        )

    def test_version_info_matches_version_tuple(self) -> None:
        vi_text = VERSION_INFO_PATH.read_text(encoding="utf-8")
        tree = ast.parse(vi_text, filename=str(VERSION_INFO_PATH))

        found_vers: dict[str, tuple[int, ...]] = {}
        string_structs: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg in ("filevers", "prodvers"):
                found_vers[node.arg] = ast.literal_eval(node.value)
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "StringStruct"
                and len(node.args) == 2
            ):
                k = ast.literal_eval(node.args[0])
                v = ast.literal_eval(node.args[1])
                string_structs[k] = v

        self.assertEqual(found_vers.get("filevers"), kopied_version.VERSION_TUPLE)
        self.assertEqual(found_vers.get("prodvers"), kopied_version.VERSION_TUPLE)
        self.assertEqual(string_structs.get("CompanyName"), "Kopied")
        self.assertEqual(
            string_structs.get("FileDescription"),
            "Kopied Encrypted Clipboard & Screenshot Vault",
        )
        self.assertEqual(string_structs.get("ProductName"), "Kopied Desktop Edition")
        self.assertEqual(string_structs.get("OriginalFilename"), "Kopied.exe")

    def test_build_installer_ps1_safety_and_pipeline(self) -> None:
        ps1_text = BUILD_PS1_PATH.read_text(encoding="utf-8")

        # Ensure no certificate-install command targets CurrentUser\Root
        install_cmd_re = re.compile(
            r"(Import-Certificate|certutil|X509Store|Add-Certificate)[^\r\n]*CurrentUser\\Root",
            re.IGNORECASE,
        )
        self.assertIsNone(
            install_cmd_re.search(ps1_text),
            "build_installer.ps1 must never install certificates into CurrentUser\\Root",
        )
        self.assertIn("TrustedPublisher", ps1_text)
        self.assertIn("signtool.exe", ps1_text)
        self.assertIn(r"C:\Users\Malcolm\AppData\Local\Programs\Python\Python312\python.exe", ps1_text)
        self.assertIn(r"C:\InnoSetup\ISCC.exe", ps1_text)
        self.assertIn("unittest discover", ps1_text)
        self.assertIn("ghp_", ps1_text)
        self.assertIn("AKIA", ps1_text)
        self.assertIn("PyInstaller", ps1_text)


if __name__ == "__main__":
    unittest.main()
