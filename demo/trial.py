#!/usr/bin/env python3
"""A trial installation beside a real one: its own copy of the code, name, volumes, ports and image.

demo/trial.py new FOLDER      copy the last commit in a folder that does not exist yet
demo/trial.py check FOLDER    stop if a command there could reach another installation
demo/trial.py delete FOLDER   delete the trial, with its data

The commands of the README are then run as they are written, in FOLDER.
See .claude/agents/product-qa.md.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

PREFIX = "lifecycleguard-trial-"
HTTPS = 18843
SOURCE = Path(__file__).resolve().parent.parent
OVERRIDE = """name: {name}
services:
  proxy:
    # Not the port 80: Caddy sends it to https://localhost/, which can be a real installation.
    ports: !override ["127.0.0.1:{https}:443"]
  web:
    image: {name}
  worker:
    image: {name}
  migrate:
    image: {name}
"""


def problems(config, folder):
    """What is not only for the trial, in what Compose itself says that it would do."""
    folder = Path(folder).resolve()
    name, found = config.get("name", ""), []
    if not re.fullmatch(PREFIX + r"[a-z0-9]+", name):
        return [f"the project is named {name!r}, and not {PREFIX}…"]
    for kind in ("volumes", "networks"):
        for key, value in (config.get(kind) or {}).items():
            if not value.get("name", "").startswith(f"{name}_") or value.get("external"):
                found.append(f"{kind}: {key} is not only for the trial")
    for key, service in config.get("services", {}).items():
        if service.get("container_name"):
            found.append(f"{key}: the name of its container is fixed")
        if service.get("build") and service.get("image") != name:
            found.append(f"{key}: the image {service.get('image')} would be replaced")
        for port in service.get("ports") or []:
            if port.get("target") == 80:
                found.append(
                    f"{key}: HTTP is redirected to https://localhost/, a real installation"
                )
            elif port.get("host_ip") != "127.0.0.1" or port.get("published") != str(HTTPS):
                found.append(f"{key}: the port {port.get('published')} is not one of the trial")
        for volume in service.get("volumes") or []:
            source = volume.get("source", "")
            if volume.get("type") == "bind" and source != "/dev/null":
                if not Path(source).resolve().is_relative_to(folder):
                    found.append(f"{key}: it opens {source}, out of the trial")
    return found


def docker(*command, folder, **options):
    # Fixed words, and the name of the trial.
    return subprocess.run(["docker", *command], cwd=folder, text=True, **options)  # noqa: S603, S607


def new(folder):
    if folder.exists():
        sys.exit(f"FAILED: {folder} already exists: a trial is never made in an existing folder")
    command = ["git", "clone", "--quiet", str(SOURCE), str(folder)]
    subprocess.run(command, check=True)  # noqa: S603
    name = PREFIX + re.sub(r"[^a-z0-9]", "", folder.name.lower())[-20:]
    text = OVERRIDE.format(name=name, https=HTTPS)
    (folder / "compose.override.yaml").write_text(text)
    print(f"Copied: {folder}, project {name}, https://localhost:{HTTPS}")
    print("Next: deploy/configure.sh localhost in this folder, then demo/trial.py check")


def check(folder):
    if not (folder / ".env").is_file():
        sys.exit("FAILED: run deploy/configure.sh localhost in this folder first")
    # As the next commands: with the variables of this shell, that are stronger than the files.
    done = docker("compose", "config", "--format", "json", folder=folder, capture_output=True)
    if done.returncode:
        sys.exit(f"FAILED: Compose does not read this folder: {done.stderr.strip()}")
    config = json.loads(done.stdout)
    found = problems(config, folder)
    name = config.get("name", "")
    command = ["ps", "-a", "--filter", f"label=com.docker.compose.project={name}", "--format"]
    command.append('{{.Label "com.docker.compose.project.working_dir"}}')
    listed = docker(*command, folder=folder, capture_output=True)
    if listed.returncode:
        sys.exit("FAILED: Docker does not answer: nothing is known")
    if set(listed.stdout.split("\n")) - {"", str(folder)}:
        found.append(f"containers of {name} come from another folder")
    if found:
        sys.exit("FAILED: run no command of Docker here:\n  " + "\n  ".join(found))
    print(f"Good: the commands of this folder only reach {name}")
    return name


def delete(folder):
    name = check(folder)
    docker("compose", "down", "--volumes", "--remove-orphans", folder=folder, check=True)
    docker("image", "rm", name, folder=folder, stdout=subprocess.DEVNULL)
    print(f"Deleted: {name}. The folder {folder} can be deleted too.")


if __name__ == "__main__":
    actions = {"new": new, "check": check, "delete": delete}
    if len(sys.argv) != 3 or sys.argv[1] not in actions:
        sys.exit(__doc__)
    actions[sys.argv[1]](Path(sys.argv[2]).resolve())
