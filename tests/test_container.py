"""The Docker packaging: Dockerfile, .dockerignore and compose.yaml.

Docker isn't needed: these read the files. The image's install and start-up steps are the
same as a clean install (tests/test_final_checks.py) plus the token rule tested here.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml
from typer.testing import CliRunner

from sre_kit.cli import app as cli

ROOT = Path(__file__).resolve().parents[1]


def _instructions() -> list[tuple[str, str]]:
    text = (ROOT / "Dockerfile").read_text().replace("\\\n", " ")
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            word, _, rest = line.partition(" ")
            out.append((word.upper(), rest.strip()))
    return out


def test_dockerfile_base_is_pinned_and_runs_as_non_root() -> None:
    ins = _instructions()
    args = dict(rest.split("=", 1) for word, rest in ins if word == "ARG" and "=" in rest)
    assert re.fullmatch(r"python:3\.12\.\d+-slim-bookworm@sha256:[0-9a-f]{64}", args["PYTHON_IMAGE"])
    assert [rest.split()[0] for word, rest in ins if word == "FROM"] == ["${PYTHON_IMAGE}"] * 2
    users = [rest for word, rest in ins if word == "USER"]
    assert users == ["10001"]
    # USER comes after every RUN, so nothing in the final image runs as root at start
    last_run = max(i for i, (w, _) in enumerate(ins) if w == "RUN")
    assert ins.index(("USER", "10001")) > last_run


def test_dockerfile_copies_only_existing_sources_and_no_secrets() -> None:
    ins = _instructions()
    for word, rest in ins:
        if word == "COPY" and not rest.startswith("--from"):
            *sources, _dest = rest.split()
            for src in sources:
                assert (ROOT / src).exists(), src
        if word == "ENV":
            assert not re.search(r"(?i)token|secret|password|api_key", rest), rest
    copied = [rest.split()[0] for word, rest in ins if word == "COPY" and not rest.startswith("--from")]
    # everything pyproject.toml force-includes into the wheel is in the build context
    assert {"src", "fixtures", "deploy/detection-pack"} <= set(copied)


def test_dockerfile_entrypoint_and_cmd_bind_with_token_rule() -> None:
    ins = dict((w, r) for w, r in _instructions() if w in ("ENTRYPOINT", "CMD", "WORKDIR", "HEALTHCHECK"))
    assert yaml.safe_load(ins["ENTRYPOINT"]) == ["sre-kit"]
    cmd = yaml.safe_load(ins["CMD"])
    assert cmd[:3] == ["ui", "--host", "0.0.0.0"] and "--demo" not in cmd
    assert "/healthz" in ins["HEALTHCHECK"]
    # the working directory is where the optional sre-kit.yaml is mounted
    assert ins["WORKDIR"] == "/config"


def test_dockerignore_keeps_state_and_secrets_out() -> None:
    rules = {r.strip() for r in (ROOT / ".dockerignore").read_text().splitlines()
             if r.strip() and not r.startswith("#")}
    for must in (".git", ".venv", ".sre-kit", "*.db", ".env", "sre-kit.yaml", "config", "postmortems"):
        assert must in rules, must
    for needed in ("src", "fixtures", "deploy", "pyproject.toml", "README.md"):
        assert needed not in rules


def _compose() -> dict:
    return yaml.safe_load((ROOT / "compose.yaml").read_text())


def test_compose_is_local_hardened_and_needs_a_token() -> None:
    services = _compose()["services"]
    assert set(services) == {"demo", "live"}
    for name, svc in services.items():
        assert svc["profiles"] == [name]
        assert svc["ports"] == ["127.0.0.1:8000:8000"], "published on loopback only"
        assert svc["read_only"] is True and svc["cap_drop"] == ["ALL"]
        assert "no-new-privileges:true" in svc["security_opt"]
        assert svc.get("privileged") is not True and "network_mode" not in svc
        assert svc["environment"]["SRE_KIT_DASHBOARD_TOKEN"].startswith("${SRE_KIT_DASHBOARD_TOKEN:?")
        mounts = " ".join(svc["volumes"])
        assert "docker.sock" not in mounts and ".kube" not in mounts
        assert all(m.endswith(":ro") for m in svc["volumes"] if not m.startswith("sre-kit-state:"))
    assert "--demo" in services["demo"]["command"] and "--demo" not in services["live"]["command"]


def test_compose_passes_secrets_by_name_only() -> None:
    for svc in _compose()["services"].values():
        for key, value in svc["environment"].items():
            if key == "SRE_KIT_DASHBOARD_TOKEN":
                continue
            assert value is None, f"{key} must be passed through from the shell, not set in the file"


def test_k8s_manifest_args_match_the_entrypoint() -> None:
    docs = list(yaml.safe_load_all((ROOT / "deploy" / "response" / "k8s" / "response.yaml").read_text()))
    deploy = next(d for d in docs if d and d.get("kind") == "Deployment")
    container = deploy["spec"]["template"]["spec"]["containers"][0]
    assert container["args"][0] == "ui", "the image's entrypoint is already sre-kit"
    assert any(m["mountPath"] == "/config" for m in container["volumeMounts"])


def test_image_command_refuses_without_token(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("SRE_KIT_DASHBOARD_TOKEN", raising=False)
    cmd = yaml.safe_load(dict(_instructions())["CMD"])
    r = CliRunner().invoke(cli, [*cmd, "--demo", "--state-dir", str(tmp_path)])
    assert r.exit_code != 0
    assert "refusing to listen on 0.0.0.0" in r.output
