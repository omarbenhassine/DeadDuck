import io
import zipfile
from pathlib import Path

import pytest
from deadduck_marshal import code_of

from deadduck.plugins.installer import nsis
from tests.bench import Bench
from tests.findings import same
from tests.installers import MSI, NSIS, NSIS_OLD, pyinstaller

EXE = "windows/exe"


@pytest.fixture
def bench(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Bench:
    def unpack(*_: object) -> None:
        """7-Zip is only there in the container."""

    monkeypatch.setattr("deadduck.plugins.installer.main.Installer.unpack", unpack)
    return Bench(tmp_path, monkeypatch, "installer")


def test_msi(bench: Bench) -> None:
    report = bench.run(MSI, "windows/msi")
    same(report.findings, {"Runs a command": "high", "start with Windows": "low"})
    assert report.files["Helper"] == b'MsgBox "hi"\n'
    assert report.files["Ask.vbs"] == b"MsgBox 1"
    assert report.files["commands.cmd"] == b"powershell.exe -w hidden -c hello"
    assert report.files["a.cab"].startswith(b"MSCF")
    assert report.facts["files"] == ["readme.txt"]
    assert report.facts["properties"]["Manufacturer"] == "Acme"


@pytest.mark.parametrize("data", [NSIS, NSIS_OLD])
def test_nsis(bench: Bench, data: bytes) -> None:
    report = bench.run(data, EXE)
    same(report.findings, {"Runs a command": "high", "start with Windows: $INSTDIR": "low"})
    assert report.facts["commands"] == [
        'powershell -w hidden -c "hello"',
        "$INSTDIR\\other.exe /q",
    ]


def test_nsis_data_is_only_looked_for_where_it_can_be() -> None:
    assert nsis.find(bytes(516) + nsis.SIGNATURE) == 512
    assert nsis.find(bytes(500) + nsis.SIGNATURE) is None


def test_pyinstaller(bench: Bench) -> None:
    scripts = {"pyiboot01_bootstrap": "x = 0", "app": "import helper"}
    modules = {"helper": "ADDRESS = 'http://bad.example.com/'", "json": "x = 1", "big.part": "y"}
    report = bench.run(pyinstaller(scripts, modules), "linux/elf")
    assert set(report.files) == {"app.pyc", "helper.pyc"}
    assert "http://bad.example.com/" in code_of(report.files["helper.pyc"])[0].constants
    assert report.facts["modules"] == ["big.part", "helper", "json"]
    assert not report.missed


def test_app_package(bench: Bench) -> None:
    made = io.BytesIO()
    with zipfile.ZipFile(made, "w") as package:
        about = '<Package><Identity Name="Tool" Publisher="CN=Acme" Version="1.0"/></Package>'
        package.writestr("AppxManifest.xml", about)
        script = '{"applications": [{"startScript": {"scriptPath": "run.ps1"}}]}'
        package.writestr("config.json", script)
    report = bench.run(made.getvalue(), "windows/msix")
    same(report.findings, {"Runs a script when the app is started: run.ps1": "medium"})
    assert report.facts["publisher"] == "CN=Acme"


def test_inno_setup_is_said_to_be_closed(bench: Bench) -> None:
    data = b"MZ" + bytes(99) + b"Inno Setup Setup Data (6.4.0)"
    assert "Inno Setup" in bench.run(data, EXE).missed
    assert not bench.run(b"MZ" + bytes(99), EXE).missed


def test_damaged_installers_are_answered(bench: Bench) -> None:
    bundle = pyinstaller({"app": "x = 1"}, {"helper": "y = 2"})
    bench.damage([(MSI, "windows/msi"), (NSIS, EXE), (NSIS_OLD, EXE), (bundle, EXE)])
