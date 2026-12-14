"""Explicit, reproducible download of the optional CPU embedding model.

Only this setup command accesses the model host. Runtime detection uses local
files exclusively. No document or outgoing request is sent by this command.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile
import urllib.request

REPOSITORY = "Xenova/bge-small-zh-v1.5"
REVISION = "75c43b069aac4d136ba6bc1122f995fedcfd2781"
WEIGHTS = {
    "fp32": ("onnx/model.onnx", 94851877,
             "69a0b846f4f116b5e6aabf9546ea6754d02264f3211a13a1bd69b31b8040749a"),
    "int8": ("onnx/model_int8.onnx", 23903394,
             "b9837c19ce154ff0726d398ee77abbc03a7faf0476c6f93016c84e531be7ebb5"),
}
SMALL_FILES = {
    "tokenizer.json": (439125, "cdb3043fc938fc918c06e66cf704c2ba58f88747"),
    "config.json": (716, "d590a6643f5dcdd0cfb0477e3c291488c16fc2d7"),
}


def prepare(destination: Path, variant: str) -> dict:
    destination.mkdir(parents=True, exist_ok=True)
    weight, size, sha = WEIGHTS[variant]
    files = [(weight, "model.onnx", size, "sha256", sha)]
    files += [(name, name, size, "git-sha1", digest)
              for name, (size, digest) in SMALL_FILES.items()]
    result = {}
    for remote, local, expected_size, algorithm, expected in files:
        path = destination / local

        def valid(candidate: Path) -> bool:
            if not candidate.is_file() or candidate.stat().st_size != expected_size:
                return False
            if algorithm == "sha256":
                with candidate.open("rb") as stream:
                    actual = hashlib.file_digest(stream, "sha256").hexdigest()
            else:
                data = candidate.read_bytes()
                actual = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
            return actual == expected

        if not valid(path):
            url = f"https://huggingface.co/{REPOSITORY}/resolve/{REVISION}/{remote}"
            print(f"Downloading pinned {variant}: {local} ({expected_size:,} bytes)", flush=True)
            fd, name = tempfile.mkstemp(prefix=f".{local}-", suffix=".tmp", dir=destination)
            temporary = Path(name)
            try:
                with os.fdopen(fd, "wb") as output, urllib.request.urlopen(url, timeout=60) as response:
                    count = 0
                    while chunk := response.read(1024 * 1024):
                        count += len(chunk)
                        if count > expected_size:
                            raise ValueError("download exceeds pinned file size")
                        output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())
                if not valid(temporary):
                    raise ValueError(f"download identity mismatch: {local}")
                os.replace(temporary, path)
            finally:
                temporary.unlink(missing_ok=True)
        with path.open("rb") as stream:
            result[local] = {"bytes": path.stat().st_size,
                             "sha256": hashlib.file_digest(stream, "sha256").hexdigest()}
    manifest = {"schema": "transpect.semantic.model/1.0", "repository": REPOSITORY,
                "revision": REVISION, "variant": variant,
                "model_id": "BAAI/bge-small-zh-v1.5", "files": result}
    (destination / "model-manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"model_directory": str(destination.resolve()), **manifest}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--variant", choices=WEIGHTS, default="int8")
    parser.add_argument("--destination", type=Path)
    args = parser.parse_args()
    destination = args.destination or (
        Path(os.environ.get("LOCALAPPDATA", Path.home())) / "TranspectTrace" /
        "models" / f"bge-small-zh-v1.5-{args.variant}")
    print(json.dumps(prepare(destination, args.variant), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
