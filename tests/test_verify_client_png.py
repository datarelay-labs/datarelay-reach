import hashlib
import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

from tools.verify_client_png import PNG, verify


class VerifyClientPngTest(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.path = Path(fixture.name)
        self.original = self.path / "original.png"
        self.bytes = PNG + b"synthetic fixture"
        self.original.write_bytes(self.bytes)
        self.digest = hashlib.sha256(self.bytes).hexdigest()

    def package(self, extension, *, referenced=True, bytes_=None):
        target = self.path / ("fixture" + extension)
        pptx = extension == ".pptx"
        container = "ppt/slides" if pptx else "word"
        section = "slide1.xml" if pptx else "document.xml"
        destination = "../media/original.png" if pptx else "media/original.png"
        part = "ppt/media/original.png" if pptx else "word/media/original.png"
        with ZipFile(target, "w") as archive:
            archive.writestr(part, self.bytes if bytes_ is None else bytes_)
            archive.writestr(container + "/" + section,
                             '<root xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" '
                             'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
                             + ('<a:blip r:embed="rId1"/>' if referenced else "") + "</root>")
            archive.writestr(container + "/_rels/" + section + ".rels",
                             '<Relationships><Relationship Id="rId1" '
                             'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" '
                             f'Target="{destination}"/></Relationships>')
        return target

    def test_docx_and_pptx_reference_matching_bytes(self):
        for extension in (".docx", ".pptx"):
            with self.subTest(extension=extension):
                result = verify(self.package(extension), self.original, self.digest)
                self.assertEqual(result["embedded_sha256"], self.digest)
                self.assertEqual(result["rendering"], "NOT_RUN")

    def test_rejects_unused_media_modified_bytes_and_mismatched_capture(self):
        for document in (
            self.package(".docx", referenced=False),
            self.package(".pptx", bytes_=self.bytes[:-1] + b"!"),
        ):
            with self.assertRaisesRegex(ValueError, "No referenced image"):
                verify(document, self.original, self.digest)
        with self.assertRaisesRegex(ValueError, "does not match"):
            verify(self.package(".docx"), self.original, "0" * 64)
