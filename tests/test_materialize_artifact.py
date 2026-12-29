import copy
import tempfile
import unittest
from pathlib import Path

from tools import materialize_artifact as m


def record(root, name, data, offset, whole, uri="isoc-artifact://download/abc"):
    (root / name).write_bytes(data)
    end = offset + len(data)
    return {"path": name, "metadata": {
        "status": "OK", "content_kind": "file", "offset_unit": "bytes",
        "resource_uri": uri + "?offset=" + str(offset), "filename": "a.pdf", "mime_type": "application/pdf",
        "total_bytes": len(whole), "sha256": m.digest(whole), "revision": m.digest(whole),
        "offset": offset, "chunk_bytes": len(data), "chunk_sha256": m.digest(data),
        "next_offset": end if end < len(whole) else None}}


class MaterializeArtifactTest(unittest.TestCase):
    def test_verified_assembly_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            whole = b"first" + b"second"
            records = [record(root, "0", b"first", 0, whole), record(root, "5", b"second", 5, whole)]
            out = root / "out.pdf"
            result = m.materialize(records[::-1], out, root)
            self.assertEqual(result["status"], "PASS")
            self.assertEqual(out.read_bytes(), whole)
            with self.assertRaises(FileExistsError):
                m.materialize(records, out, root)
            for change in ["missing", "duplicate", "wrong_hash", "wrong_revision", "bad_offset", "wrong_next",
                           "bad_final", "other_artifact", "other_name"]:
                bad = copy.deepcopy(records)
                if change == "missing": bad.pop()
                elif change == "duplicate": bad.append(bad[0])
                elif change == "wrong_hash": bad[1]["metadata"]["chunk_sha256"] = "0" * 64
                elif change == "wrong_revision": bad[1]["metadata"]["revision"] = "0" * 64
                elif change == "bad_offset": bad[1]["metadata"]["offset"] = 4
                elif change == "wrong_next": bad[0]["metadata"]["next_offset"] = 6
                elif change == "other_artifact": bad[1]["metadata"]["resource_uri"] = "isoc-artifact://download/xyz?offset=5"
                elif change == "other_name": bad[1]["metadata"]["filename"] = "b.pdf"
                elif change == "bad_final":
                    for item in bad:
                        item["metadata"]["sha256"] = item["metadata"]["revision"] = "0" * 64
                target = root / change
                with self.subTest(change=change), self.assertRaises(ValueError):
                    m.materialize(bad, target, root)
                self.assertFalse(target.exists())
            (root / "5").write_bytes(b"bad")
            with self.assertRaises(ValueError):
                m.materialize(records, root / "tampered", root)
            self.assertFalse((root / "tampered").exists())

    def test_the_limits_are_those_of_reach(self):
        self.assertEqual(m.MAX_RECORDS, (320 * 1024 * 1024) // (16 * 1024))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # A client that asked for small parts: more of them than 64 MiB in the largest parts would be.
            whole = bytes(range(256)) * 1200
            records = [record(root, str(at), whole[at:at + 1024], at, whole) for at in range(0, len(whole), 1024)]
            self.assertGreater(len(records), 128)
            out = root / "many"
            self.assertEqual(m.materialize(records[::-1], out, root)["bytes"], len(whole))
            self.assertEqual(out.read_bytes(), whole)
            empty = [record(root, "empty", b"", 0, b"")]
            self.assertEqual(m.materialize(empty, root / "nothing", root)["bytes"], 0)
            for total in [m.MAX_FILE + 1, True, -1, "5"]:
                bad = copy.deepcopy(records)
                for item in bad:
                    item["metadata"]["total_bytes"] = total
                with self.subTest(total=total), self.assertRaises(ValueError):
                    m.materialize(bad, root / "refused", root)
            self.assertFalse((root / "refused").exists())
            self.assertEqual([path.name for path in root.iterdir() if path.is_dir()], [])

    def test_status_case_and_whole_single_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = b"complete"
            records = [record(root, "only", data, 0, data)]
            records[0]["metadata"]["status"] = "ok"
            out = root / "single.bin"
            self.assertEqual(m.materialize(records, out, root)["bytes"], len(data))
            self.assertEqual(out.read_bytes(), data)


if __name__ == "__main__":
    unittest.main()
