"""Unit-suite isolation: native network management is never host execution."""

import os
import shlex
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest

_NETWORK_MANAGEMENT_COMMANDS = frozenset(
    {
        "bridge",
        "ifconfig",
        "ip",
        "networkctl",
        "nmcli",
        "service",
        "systemctl",
    }
)
_ALLOWED_SUBPROCESSES = frozenset({"git"})

# The single audited exception to the guard below is ``script_sandbox``. It
# runs only these repository scripts, and gives them only these host utilities;
# every other program they call must be a fake installed by the test. Adding an
# entry to either collection is a reviewed decision, not a convenience.
_ROOT = Path(__file__).parents[2]
_SANDBOXED_SCRIPTS = frozenset({"scripts/run-network-vm-tests.sh"})
_SANDBOX_HOST_TOOLS = frozenset(
    {
        "awk",
        "basename",
        "bash",
        "cat",
        "date",
        "dirname",
        "grep",
        "mkdir",
        "od",
        "python3",
        "realpath",
        "rm",
        "touch",
        "tr",
    }
)
_HOST_POPEN = subprocess.Popen  # bound before any test replaces it


def _command_name(arguments: object) -> str | None:
    if isinstance(arguments, Sequence) and not isinstance(arguments, str) and arguments:
        return Path(str(arguments[0])).name
    return None


def _reject_native_network_command(arguments: object, shell: object = False) -> None:
    if shell:
        raise AssertionError("unit test attempted shell command execution")
    command = _command_name(arguments)
    if command in _NETWORK_MANAGEMENT_COMMANDS:
        raise AssertionError(
            "unit test attempted native network-management command "
            f"{command!r}; install an explicit fake instead"
        )
    if command not in _ALLOWED_SUBPROCESSES:
        raise AssertionError(
            "unit test attempted unknown subprocess command "
            f"{command!r}; install an explicit fake instead"
        )


@pytest.fixture(autouse=True)
def block_native_network_management(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if a unit fixture accidentally forwards a host mutation.

    Tests may run Git and other local, non-network commands when needed. Any
    Linux network-management executable must be explicitly replaced by that
    test's fake; forwarding it to the developer host is never permitted.
    """
    original_run = subprocess.run
    original_popen = subprocess.Popen

    def run(arguments: object = None, *args: object, **kwargs: object):
        _reject_native_network_command(
            kwargs.get("args", arguments), kwargs.get("shell", False)
        )
        if arguments is None and "args" in kwargs:
            return original_run(*args, **kwargs)
        return original_run(arguments, *args, **kwargs)

    def popen(arguments: object = None, *args: object, **kwargs: object):
        _reject_native_network_command(
            kwargs.get("args", arguments), kwargs.get("shell", False)
        )
        if arguments is None and "args" in kwargs:
            return original_popen(*args, **kwargs)
        return original_popen(arguments, *args, **kwargs)

    def system(command: object) -> int:
        raise AssertionError("unit test attempted shell command execution")

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(subprocess, "Popen", popen)
    monkeypatch.setattr(os, "system", system)


class ScriptSandbox:
    """Run one audited repository script with nothing but fakes on its PATH.

    The child sees a single private directory as its whole ``PATH``. It holds
    links to the benign utilities listed above, the test's fakes, and a
    tripwire for every network-management command; no host directory is
    searched, so an unlisted program fails with "command not found" instead of
    reaching the developer host.

    This confines command lookup, not the process: a script that named a
    program by absolute path would escape it. ``test_unit_isolation`` therefore
    also audits the listed scripts for absolute program paths.
    """

    def __init__(self, directory: Path) -> None:
        self.bin = directory / "bin"
        self._directory = directory
        self._tripwire = directory / "native-network-commands.log"
        self.bin.mkdir(parents=True)
        for name in sorted(_SANDBOX_HOST_TOOLS):
            (self.bin / name).symlink_to(self._host_tool(name))
        for name in sorted(_NETWORK_MANAGEMENT_COMMANDS):
            self._write_program(
                name,
                f"printf '%s\\n' \"${{0##*/}} $*\" >> "
                f"{shlex.quote(str(self._tripwire))}\nexit 126\n",
            )

    @property
    def audited_scripts(self) -> tuple[Path, ...]:
        return tuple(_ROOT / name for name in sorted(_SANDBOXED_SCRIPTS))

    def install_fake(self, name: str, body: str) -> None:
        """Provide a fake program, written as the body of a Bash script."""
        if not name or name != Path(name).name or name.startswith("."):
            raise AssertionError(f"unsafe fake program name {name!r}")
        if name in _NETWORK_MANAGEMENT_COMMANDS | _SANDBOX_HOST_TOOLS:
            raise AssertionError(
                f"a fake must not replace the guarded sandbox program {name!r}"
            )
        self._write_program(name, body)

    def run(
        self, script: Path, *arguments: str, timeout: float, **environment: str
    ) -> subprocess.CompletedProcess[str]:
        if script.resolve() not in {path.resolve() for path in self.audited_scripts}:
            raise AssertionError(
                f"{script} is not an audited sandbox script; unit tests must not "
                "execute it"
            )
        unexpected = sorted(key for key in environment if not key.startswith("FAKE_"))
        if unexpected:
            raise AssertionError(
                "sandboxed scripts receive only FAKE_* variables, not "
                + ", ".join(unexpected)
            )
        command = [str(self.bin / "bash"), str(script), *arguments]
        # Deliberately not ``subprocess.run``: the guard rejects this command,
        # and nothing of the developer's environment is inherited.
        process = _HOST_POPEN(
            command,
            cwd=self._directory,
            env={"PATH": str(self.bin), **environment},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except BaseException:
            process.kill()
            process.communicate()
            raise
        if self._tripwire.exists():
            attempted = "; ".join(self._tripwire.read_text().splitlines())
            raise AssertionError(
                "sandboxed script attempted native network-management command: "
                f"{attempted}; install an explicit fake instead"
            )
        return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)

    def _write_program(self, name: str, body: str) -> None:
        program = self.bin / name
        program.write_text(f"#!{self._host_tool('bash')}\n{body}", encoding="utf-8")
        program.chmod(0o755)

    @staticmethod
    def _host_tool(name: str) -> str:
        # Fixed system directories: the developer's PATH does not choose tools.
        path = shutil.which(name, path="/usr/bin:/bin")
        if path is None:
            raise AssertionError(f"sandbox host utility is unavailable: {name}")
        return path


@pytest.fixture
def script_sandbox(tmp_path: Path) -> ScriptSandbox:
    """The only way a unit test may execute a repository shell script."""
    return ScriptSandbox(tmp_path / "sandbox")

from physical_host import physical_host  # noqa: E402,F401
