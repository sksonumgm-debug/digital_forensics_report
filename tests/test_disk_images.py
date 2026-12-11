import hashlib
import json
import os
import tempfile
import unittest

from analyzer import sha256_file
from forensic_images import (
    ANALYSIS_TOOLS, RECOVERY_TOOLS, ForensicImageError, _parse_partitions,
    analyze_image, recover_image, require_tools,
)
from tests.disk_fixtures import (
    DELETED_TEXT, KEEP_TEXT, build_e01, build_partitioned_fat_image, fixture_tools_available,
)

MMLS_OUTPUT = """DOS Partition Table
Offset Sector: 0
Units are in 512-byte sectors

      Slot      Start        End          Length       Description
000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)
001:  -------   0000000000   0000002047   0000002048   Unallocated
002:  000:000   0000002048   0000004927   0000002880   DOS FAT12 (0x01)
003:  000:001   0000004928   0000020479   0000015552   Linux (0x83)
"""


def tsk_available():
    try:
        require_tools(ANALYSIS_TOOLS + RECOVERY_TOOLS)
    except ForensicImageError:
        return False
    return fixture_tools_available()


class PartitionParsingTests(unittest.TestCase):
    def test_mmls_rows_are_parsed_and_meta_rows_skipped(self):
        sector_size, partitions = _parse_partitions(MMLS_OUTPUT)
        self.assertEqual(sector_size, 512)
        self.assertEqual([p["start_sector"] for p in partitions], [2048, 4928])
        self.assertEqual(partitions[0]["offset_bytes"], 2048 * 512)
        self.assertEqual(partitions[1]["description"], "Linux (0x83)")

    def test_missing_tools_are_reported(self):
        with self.assertRaises(ForensicImageError) as context:
            require_tools(("definitely-not-a-sleuthkit-tool",))
        self.assertIn("definitely-not-a-sleuthkit-tool", str(context.exception))


@unittest.skipUnless(tsk_available(), "The Sleuth Kit and mtools are required for disk-image tests.")
class SleuthKitImageTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.raw = build_partitioned_fat_image(self.temp_dir.name)
        self.raw_sha256 = sha256_file(self.raw)

    def tearDown(self):
        self.temp_dir.cleanup()

    def check_image(self, path, image_type):
        artifacts = os.path.join(self.temp_dir.name, f"artifacts-{image_type}")
        before = sha256_file(path)
        analysis = analyze_image(path, image_type, artifacts)
        self.assertEqual(analysis["logical_sha256"], self.raw_sha256)
        self.assertEqual(len(analysis["partitions"]), 1)
        partition = analysis["partitions"][0]
        self.assertEqual(partition["start_sector"], 2048)
        self.assertIn("FAT12", partition["filesystem_info"])
        listing = partition["file_listing"]
        self.assertEqual(listing["deleted_entry_count"], 1)
        self.assertTrue(any("KEEP.TXT" in line for line in listing["sample"]))
        listing_path = os.path.join(artifacts, listing["listing_file"])
        self.assertEqual(sha256_file(listing_path), listing["listing_sha256"])

        recovery = recover_image(path, image_type, analysis, artifacts)
        with open(os.path.join(artifacts, recovery["manifest_file"]), encoding="utf-8") as manifest:
            records = {json.loads(line)["path"]: json.loads(line) for line in manifest}
        self.assertEqual(recovery["recovered_file_count"], 2)
        self.assertEqual(records["partition_1/KEEP.TXT"]["sha256"], hashlib.sha256(KEEP_TEXT).hexdigest())
        deleted = next(record for name, record in records.items() if name.endswith("ECRET.TXT"))
        self.assertEqual(deleted["sha256"], hashlib.sha256(DELETED_TEXT).hexdigest())
        self.assertEqual(sha256_file(path), before)

    def test_raw_image_partition_listing_and_deleted_file_recovery(self):
        self.check_image(self.raw, "raw")

    def test_e01_image_decodes_to_the_same_logical_content(self):
        e01 = build_e01(self.raw)
        if not e01:
            self.skipTest("ewfacquire is required to build an E01 test image.")
        self.check_image(e01, "ewf")


if __name__ == "__main__":
    unittest.main()
