#!/usr/bin/env python3
"""Client-side original file materialization for artifact_fetch chunks. No network or credentials.

Adapted from the ISOC Web MCP scripts/materialize-file.py, which was verified with actual ChatGPT and Claude:
same manifest, same checks, same exclusive output written only after the whole file verifies. Only the identity
fields differ, because an artifact is named by its resource URI and filename rather than by a source URL."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile

MAX_FILE = 64 * 1024 * 1024
MAX_CHUNK = 524288
MAX_RECORDS = 128  # 64 MiB at 512 KiB, plus room for smaller limits


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source(meta):
    return str(meta["resource_uri"]).split("?", 1)[0]


def materialize(records, destination, base):
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_RECORDS:
        raise ValueError("expected 1–%d chunk records" % MAX_RECORDS)
    first = records[0]["metadata"]
    identity = ("filename", "mime_type", "total_bytes", "sha256", "revision")
    total = first["total_bytes"]
    if type(total) is not int or not 0 < total <= MAX_FILE:
        raise ValueError("invalid total_bytes")
    if first["revision"] != first["sha256"]:
        raise ValueError("revision mismatch")
    ordered = sorted(records, key=lambda r: r["metadata"]["offset"])
    offset = 0
    whole = bytearray()
    for record in ordered:
        meta = record["metadata"]
        if (str(meta["status"]).lower() != "ok" or meta["content_kind"] != "file"
                or meta["offset_unit"] != "bytes"
                or source(meta) != source(first)
                or any(meta[k] != first[k] for k in identity)):
            raise ValueError("mixed or invalid file metadata")
        length = meta["chunk_bytes"]
        if (type(meta["offset"]) is not int or meta["offset"] != offset
                or type(length) is not int or not 0 < length <= MAX_CHUNK
                or offset + length > total):
            raise ValueError("gap, overlap, or invalid chunk size")
        with (base / record["path"]).open("rb") as stream:
            data = stream.read(length + 1)
        if len(data) != length or digest(data) != meta["chunk_sha256"]:
            raise ValueError("chunk size or SHA-256 mismatch")
        offset += length
        if meta["next_offset"] != (offset if offset < total else None):
            raise ValueError("invalid continuation")
        whole.extend(data)
    if offset != total or digest(whole) != first["sha256"]:
        raise ValueError("incomplete file or final SHA-256 mismatch")
    # Publish only verified bytes; never overwrite an existing destination.
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        verified = Path(tmp) / "verified"
        with verified.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(whole)
        os.link(verified, destination)
    return {"status": "PASS", "path": str(destination), "bytes": total,
            "sha256": first["sha256"], "mime_type": first["mime_type"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path,
                        help="JSON list of {metadata, path}: metadata is each artifact_fetch structuredContent, "
                             "path the local file that holds that chunk's decoded bytes")
    parser.add_argument("output", type=Path, help="new local output path")
    args = parser.parse_args()
    try:
        records = json.loads(args.manifest.read_text())
        print(json.dumps(materialize(records, args.output, args.manifest.parent)))
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(1, f"Materialization failed: {error}\n")


if __name__ == "__main__":
    main()
