"""The quick deploy's guards and the buckets setup creates, with a fake gcloud."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from framework.cloud.resolver import PILLAR_SLUGS

ROOT = Path(__file__).resolve().parents[2]
QUICK = "cloud_install/deploy-cloudrun.sh"
SETUP = "cloud_install/provision-gcp-project.sh"
NORMAL = "cloud_install/deploy-cloudrun-secrets.sh"
BASH = shutil.which("bash")
KEY_VARS = (
    "GEMINI_FLASH_API_KEY", "GEMINI_PRO_API_KEY", "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY", "OPENAI_CYBER_API_KEY", "ANTHROPIC_CYBER_API_KEY",
)
PASSWORD = "a-long-test-password"

FAKE_GCLOUD = """#!/bin/bash
echo "$*" >> "${FAKE_LOG}"
case "$*" in
    "storage buckets describe"*)
        for b in ${FAKE_MISSING_BUCKETS:-}; do
            case "$*" in *"-${b} "*) echo "NOT_FOUND" >&2; exit 1 ;; esac
        done ;;
    "secrets versions access"*) echo "a-real-value" ;;
    "auth list"*|"config get-value account"*) echo "operator@corp.example" ;;
    *get-iam-policy*) echo "member" ;;
    "auth print-access-token"*) ;;
    "projects describe"*) echo "123" ;;
esac
exit 0
"""

pytestmark = pytest.mark.skipif(
    BASH is None or "system32" in BASH.lower(), reason="needs a POSIX bash"
)


@pytest.fixture
def run(tmp_path):
    fake = tmp_path / "bin"
    fake.mkdir()
    gcloud = fake / "gcloud"
    gcloud.write_text(FAKE_GCLOUD, encoding="utf-8", newline="\n")
    gcloud.chmod(0o755)
    repo = tmp_path / "repo"
    (repo / "cloud_install").mkdir(parents=True)
    (repo / "framework/cloud").mkdir(parents=True)
    for name in (
        QUICK, SETUP, NORMAL, "cloud_install/Dockerfile.cloudrun",
        "framework/cloud/resolver.py",
    ):
        text = (ROOT / name).read_text(encoding="utf-8")
        (repo / name).write_text(text, encoding="utf-8", newline="\n")
    log = tmp_path / "calls.log"
    log.write_text("", encoding="utf-8")

    def go(script, **extra):
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("EVENTMILL_", "CLOUD_RUN_", "GOOGLE_", "TTYD_"))
            and k not in KEY_VARS
        }
        env.update(
            PATH=f"{fake}{os.pathsep}{env['PATH']}",
            FAKE_LOG=log.as_posix(),
            GOOGLE_CLOUD_PROJECT="demo-project",
            CLOUD_RUN_REGION="us-central1",
            EVENTMILL_BUCKET_PREFIX="demo",
            EVENTMILL_DEPLOY_ENV=(tmp_path / "none.env").as_posix(),
            SKIP_BUILD="1",
        )
        env.update(extra)
        done = subprocess.run(
            [BASH, script], cwd=repo, env=env, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, encoding="utf-8", timeout=120,
        )
        return done, log.read_text(encoding="utf-8").splitlines()

    return go


@pytest.mark.parametrize(
    "env",
    [
        {"TTYD_PASSWORD": PASSWORD},
        {"TTYD_PASSWORD": PASSWORD, "OPENAI_API_KEY": "placeholder"},
        {"GEMINI_FLASH_API_KEY": "k"},
        {"GEMINI_FLASH_API_KEY": "k", "TTYD_PASSWORD": "changeme"},
    ],
    ids=["no-key", "placeholder-key", "no-password", "changeme"],
)
def test_quick_deploy_stops_before_calling_gcloud(run, env):
    done, calls = run(QUICK, **env)
    assert done.returncode == 1
    assert calls == []
    assert NORMAL in done.stdout


@pytest.mark.parametrize("key", KEY_VARS)
def test_quick_deploy_runs_with_any_one_key_and_a_password(run, key):
    done, calls = run(QUICK, TTYD_PASSWORD=PASSWORD, **{key: "secret-key-value"})
    assert done.returncode == 0, done.stdout + done.stderr
    deploy = next(c for c in calls if c.startswith("run deploy"))
    assert f"TTYD_PASSWORD={PASSWORD}" in deploy
    assert "secret-key-value" not in done.stdout
    assert PASSWORD not in done.stdout


def test_setup_creates_a_bucket_for_every_pillar(run):
    slugs = [*PILLAR_SLUGS.values(), "common"]
    done, calls = run(SETUP, FAKE_MISSING_BUCKETS=" ".join(slugs))
    created = {
        c.split()[3] for c in calls if c.startswith("storage buckets create")
    }
    assert created == {f"gs://demo-{s}" for s in slugs}, done.stdout + done.stderr


def test_missing_newer_bucket_warns_and_names_the_setup_script(run):
    done, calls = run(NORMAL, FAKE_MISSING_BUCKETS="incident-response")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "demo-incident-response not provisioned" in done.stdout
    assert SETUP in done.stdout
    assert any(c.startswith("run deploy") for c in calls)


def test_missing_core_bucket_still_stops_the_deploy(run):
    done, calls = run(NORMAL, FAKE_MISSING_BUCKETS="common")
    assert done.returncode == 1
    assert not any(c.startswith("run deploy") for c in calls)
