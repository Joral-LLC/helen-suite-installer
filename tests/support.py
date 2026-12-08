"""Shared helpers for the unit tests. Standard library only; not collected as a test module."""
from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = REPO_ROOT / "tools"
WINDOWS_DIR = REPO_ROOT / "installer" / "windows"
SERVER_DIR = REPO_ROOT / "server"
WORKFLOW_FILE = REPO_ROOT / ".github" / "workflows" / "release.yml"

_MODULES: dict[str, ModuleType] = {}


def load_module(name: str, path: Path) -> ModuleType:
    """Import a script by file path once and cache it."""
    if name in _MODULES:
        return _MODULES[name]
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    _MODULES[name] = module
    return module


def scanner() -> ModuleType:
    return load_module("privacy_leak_scan", TOOLS_DIR / "privacy_leak_scan.py")


def manifest_validator() -> ModuleType:
    return load_module("validate_manifest", TOOLS_DIR / "validate_manifest.py")


def wizard() -> ModuleType:
    return load_module("first_run_wizard", WINDOWS_DIR / "first_run_wizard.py")


def module_manager() -> ModuleType:
    return load_module("module_manager", WINDOWS_DIR / "module_manager.py")


def build_release() -> ModuleType:
    return load_module("build_release", WINDOWS_DIR / "build_release.py")


def clean_env(**overrides: str) -> dict[str, str]:
    """Copy of the environment without leak-scan denylist variables, plus overrides."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("HELEN_LEAKSCAN_")}
    env.update(overrides)
    return env


def run_python(script: Path, *args: object, cwd: Path | None = None, env: dict[str, str] | None = None,
               input_text: str | None = None, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    """Run a repository script with the current interpreter in isolated mode."""
    return subprocess.run(
        [sys.executable, "-I", "-B", str(script), *(str(a) for a in args)],
        cwd=str(cwd) if cwd else None, env=env, input=input_text, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=timeout, check=False,
    )


def find_bash() -> str | None:
    """Locate a real bash. On Windows prefer Git for Windows and skip the WSL launcher stubs."""
    if os.name != "nt":
        return shutil.which("bash")
    git = shutil.which("git")
    if git:
        for parent in list(Path(git).resolve().parents)[:3]:
            for candidate in (parent / "bin" / "bash.exe", parent / "usr" / "bin" / "bash.exe"):
                if candidate.is_file():
                    return str(candidate)
    found = shutil.which("bash")
    if found and "system32" not in found.lower() and "windowsapps" not in found.lower():
        return found
    return None


def git_available() -> bool:
    return shutil.which("git") is not None
