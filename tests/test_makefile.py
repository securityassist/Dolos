"""The Makefile names only services and profiles that the lab's compose file has."""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).parent.parent
MAKEFILE = (ROOT / "Makefile").read_text()
SERVICES = yaml.safe_load((ROOT / "lab/docker-compose.yml").read_text())["services"]


def test_every_service_and_profile_in_the_makefile_exists():
    run = set(re.findall(r"run --rm ([a-z][\w-]*)", MAKEFILE))
    profiles = set(re.findall(r"--profile ([a-z][\w-]*)", MAKEFILE))
    assert len(run) >= 3 and run <= set(SERVICES), run - set(SERVICES)
    known = {p for s in SERVICES.values() for p in s.get("profiles", [])}
    assert profiles and profiles <= known, profiles - known
