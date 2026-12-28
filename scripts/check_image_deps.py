"""Run inside the image (`just image-check`, CI): the image's dependency versions must equal pyproject.toml's pins.

argv[1] is the text of pyproject.toml.
"""

import importlib.metadata
import re
import sys
import tomllib

pins = tomllib.loads(sys.argv[1])["project"]["dependencies"]
wrong = []
for pin in pins:
    # A pin may name an extra, as in cartography[neo4j-rust]==0.145.0; the extra's packages come with the lock.
    name, version = re.fullmatch(r"([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?==([^;\s]+)", pin).groups()
    found = importlib.metadata.version(name)
    if found != version:
        wrong.append(f"{name}: image {found}, pyproject.toml {version}")
if wrong:
    raise SystemExit("image and pyproject.toml disagree: " + "; ".join(wrong))
print("image dependencies match pyproject.toml:", ", ".join(pins))
