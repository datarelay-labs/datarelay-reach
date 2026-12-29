#!/usr/bin/env python3
"""Client-side original file materialization for artifact_fetch chunks. No network or credentials.

Adapted from the ISOC Web MCP scripts/materialize-file.py, which was verified with actual ChatGPT and Claude:
same manifest, same checks, same exclusive output that appears only after the whole file verifies. Only the identity
fields differ, because an artifact is named by its resource URI and filename rather than by a source URL.

The limits are those of Reach itself: a file of up to 320 MiB, in parts of whatever size up to 512 KiB the client asked
for. The parts are read one at a time and written as they are verified, so that a large file needs no memory of its size."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile

MAX_FILE = 320 * 1024 * 1024
MAX_CHUNK = 524288
MAX_RECORDS = 16384  # 320 MiB in parts of 20 KiB; the manifest itself stays a small file


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source(meta):
    return str(meta["resource_uri"]).split("?", 1)[0]


def whole_number(value):
    return type(value) is int and value >= 0


def in_order(records):
    """The parts by their place; each place once."""
    parts = {}
    for record in records:
        offset = record["metadata"]["offset"]
        if not whole_number(offset) or offset in parts:
            raise ValueError("invalid or repeated offset")
        parts[offset] = record
    return [parts[offset] for offset in sorted(parts)]


def materialize(records, destination, base):
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_RECORDS:
        raise ValueError("expected 1–%d chunk records" % MAX_RECORDS)
    first = records[0]["metadata"]
    identity = ("filename", "mime_type", "total_bytes", "sha256", "revision")
    total = first["total_bytes"]
    if not whole_number(total) or total > MAX_FILE:
        raise ValueError("invalid total_bytes")
    if first["revision"] != first["sha256"]:
        raise ValueError("revision mismatch")
    for record in records:
        meta = record["metadata"]
        if (str(meta["status"]).lower() != "ok" or meta["content_kind"] != "file"
                or meta["offset_unit"] != "bytes"
                or source(meta) != source(first)
                or any(meta[k] != first[k] for k in identity)):
            raise ValueError("mixed or invalid file metadata")
    offset = 0
    whole = hashlib.sha256()
    # Publish only verified bytes; never overwrite an existing destination.
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        verified = Path(tmp) / "verified"
        with verified.open("xb") as target:
            os.fchmod(target.fileno(), 0o600)
            for record in in_order(records):
                meta = record["metadata"]
                length = meta["chunk_bytes"]
                # An empty file is one empty part.
                if (meta["offset"] != offset or not whole_number(length) or length > MAX_CHUNK
                        or (length == 0) != (total == 0) or offset + length > total):
                    raise ValueError("gap, overlap, or invalid chunk size at offset %d" % offset)
                with (base / record["path"]).open("rb") as stream:
                    data = stream.read(length + 1)
                if len(data) != length or digest(data) != meta["chunk_sha256"]:
                    raise ValueError("chunk size or SHA-256 mismatch at offset %d" % offset)
                offset += length
                if meta["next_offset"] != (offset if offset < total else None):
                    raise ValueError("invalid continuation at offset %d" % meta["offset"])
                whole.update(data)
                target.write(data)
            target.flush()
            os.fsync(target.fileno())
        if offset != total or whole.hexdigest() != first["sha256"]:
            raise ValueError("incomplete file or final SHA-256 mismatch")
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
