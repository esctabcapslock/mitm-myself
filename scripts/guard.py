"""Check publishable files without printing matched data."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

staged = sys.argv[1:] == ["--staged"]
command = (["diff", "--cached", "--name-only", "--diff-filter=ACMRT", "-z"]
           if staged else ["ls-files", "--cached", "--others", "--exclude-standard", "-z"])
paths = subprocess.check_output(["git", *command]).split(b"\0")
patterns = [
    re.compile(rb"(?:/(?:Users|home)/|[A-Za-z]:\\\\Users\\\\)[^/\\\\\s]+", re.I),
    re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"),
]
failed = False
with tempfile.TemporaryDirectory() as directory:
    for entry in filter(None, paths):
        path = Path(os.fsdecode(entry))
        if staged:
            data = subprocess.check_output(["git", "show", ":" + str(path)])
        elif path.is_symlink():
            data = os.fsencode(os.readlink(path))
        elif path.is_file():
            data = path.read_bytes()
        else:
            continue
        if b"\0" in data:
            continue
        for number, line in enumerate(data.splitlines(), 1):
            if any(pattern.search(line) for pattern in patterns):
                print(f"{path}:{number}: possible identifying path or private key", file=sys.stderr)
                failed = True
        if staged and not failed and path.suffix in (".rs", ".swift"):
            copy = Path(directory) / path.name
            copy.write_bytes(data)
            if path.suffix == ".swift":
                check = ["swiftformat", "--lint", "--config", ".swiftformat", "--cache", "ignore"]
            else:
                check = ["rustfmt", "--check", "--edition", "2021", "--config", "skip_children=true"]
            failed |= subprocess.run([*check, str(copy)], stdout=subprocess.DEVNULL).returncode != 0
if failed:
    sys.exit(1)
