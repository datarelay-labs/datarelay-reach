#!/usr/bin/env python3
"""Check that a client-authored Office document references the exact original PNG."""
import argparse
import hashlib
import json
import posixpath
import re
from pathlib import Path
from xml.etree import ElementTree
from zipfile import BadZipFile, ZipFile

PNG = b"\x89PNG\r\n\x1a\n"
OFFICE_REL = {
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
    "http://purl.oclc.org/ooxml/officeDocument/relationships",
}
DRAWING = {
    "{http://schemas.openxmlformats.org/drawingml/2006/main}blip",
    "{http://purl.oclc.org/ooxml/drawingml/main}blip",
}


def read_xml(archive, part):
    with archive.open(part) as source:
        data = source.read(8 * 1024 * 1024 + 1)
    if len(data) > 8 * 1024 * 1024:
        raise ValueError("Office XML part exceeds the evidence reader budget")
    if b"<!DOCTYPE" in data.upper() or b"<!ENTITY" in data.upper():
        raise ValueError("Office XML declarations beyond the format are unsupported")
    return ElementTree.fromstring(data)


def parts_for(extension, names):
    if extension == ".docx":
        return [
            part for part in names
            if part == "word/document.xml" or re.fullmatch(r"word/(header|footer)\d+\.xml", part)
        ]
    return [part for part in names if re.fullmatch(r"ppt/slides/slide\d+\.xml", part)]


def referenced_media(archive, extension):
    names = archive.namelist()
    if len(names) != len(set(names)):
        raise ValueError("Office package has duplicate part names")
    names = set(names)
    media_dir = "word/media/" if extension == ".docx" else "ppt/media/"
    for part in parts_for(extension, names):
        container, filename = posixpath.split(part)
        rel_path = posixpath.join(container, "_rels", filename + ".rels")
        if rel_path not in names:
            continue
        rel = read_xml(archive, rel_path)
        targets = {}
        for row in rel:
            if row.get("TargetMode", "Internal") != "Internal":
                continue
            target = row.get("Target", "")
            if row.get("Type", "") not in {namespace + "/image" for namespace in OFFICE_REL}:
                continue
            path = posixpath.normpath(target[1:] if target.startswith("/") else posixpath.join(container, target))
            if path.startswith(media_dir) and path in names:
                key = row.get("Id")
                if key in targets:
                    raise ValueError("Office part has duplicate image relationships")
                targets[key] = path
        for node in read_xml(archive, part).iter():
            if node.tag not in DRAWING:
                continue
            for namespace in OFFICE_REL:
                key = node.get("{" + namespace + "}embed")
                if key in targets:
                    yield part, targets[key]


def verify(document, original, capture_sha256):
    extension = document.suffix.lower()
    if extension not in {".docx", ".pptx"}:
        raise ValueError("Expected a DOCX or PPTX file")
    if not re.fullmatch(r"[a-f0-9]{64}", capture_sha256):
        raise ValueError("The native capture SHA-256 must have 64 lowercase hex digits")
    with original.open("rb") as source:
        if source.read(len(PNG)) != PNG:
            raise ValueError("Original evidence is not a PNG")
        source.seek(0)
        if hashlib.file_digest(source, "sha256").hexdigest() != capture_sha256:
            raise ValueError("Original PNG does not match the native capture hash")
    original_size = original.stat().st_size
    with ZipFile(document) as archive:
        for document_part, media_part in referenced_media(archive, extension):
            if archive.getinfo(media_part).file_size != original_size:
                continue
            with archive.open(media_part) as source:
                if hashlib.file_digest(source, "sha256").hexdigest() == capture_sha256:
                    return {"embedded_sha256": capture_sha256, "document_part": document_part,
                            "media_part": media_part, "rendering": "NOT_RUN"}
    raise ValueError("No referenced image matches the original PNG")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--document", type=Path, required=True)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--sha256", required=True, help="Original capture metadata SHA-256")
    args = parser.parse_args()
    try:
        result = verify(args.document, args.original, args.sha256)
    except (OSError, BadZipFile, ElementTree.ParseError, ValueError) as error:
        parser.exit(1, f"PNG evidence check failed: {error}\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
