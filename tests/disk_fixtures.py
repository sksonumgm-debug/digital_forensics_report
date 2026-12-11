import os
import shutil
import struct
import subprocess

KEEP_TEXT = b"quarterly figures\n"
DELETED_TEXT = b"confidential exfil plan\n"
PARTITION_START = 2048


def fixture_tools_available():
    return all(shutil.which(name) for name in ("mformat", "mcopy", "mdel"))


def build_partitioned_fat_image(directory):
    """A 1.44 MB FAT12 file system inside an MBR partition at sector 2048, with one deleted file."""
    environment = {**os.environ, "MTOOLS_SKIP_CHECK": "1"}
    filesystem = os.path.join(directory, "fs.img")
    keep = os.path.join(directory, "keep.txt")
    secret = os.path.join(directory, "secret.txt")
    with open(keep, "wb") as handle:
        handle.write(KEEP_TEXT)
    with open(secret, "wb") as handle:
        handle.write(DELETED_TEXT)
    for command in (
        ["mformat", "-C", "-f", "1440", "-v", "EVIDENCE", "-i", filesystem, "::"],
        ["mcopy", "-i", filesystem, keep, "::/KEEP.TXT"],
        ["mcopy", "-i", filesystem, secret, "::/SECRET.TXT"],
        ["mdel", "-i", filesystem, "::/SECRET.TXT"],
    ):
        subprocess.run(command, check=True, env=environment, capture_output=True)
    with open(filesystem, "rb") as handle:
        data = handle.read()
    mbr = bytearray(512)
    mbr[446:462] = struct.pack("<B3sB3sII", 0, b"\0\0\0", 0x01, b"\0\0\0", PARTITION_START, len(data) // 512)
    mbr[510:512] = b"\x55\xaa"
    image = os.path.join(directory, "usb_stick.dd")
    with open(image, "wb") as handle:
        handle.write(bytes(mbr) + b"\0" * (PARTITION_START * 512 - 512) + data)
    for path in (filesystem, keep, secret):
        os.remove(path)
    return image


def build_e01(raw_path):
    if not shutil.which("ewfacquire"):
        return None
    target = os.path.splitext(raw_path)[0] + "_ewf"
    subprocess.run([
        "ewfacquire", "-u", "-t", target, "-c", "none", "-f", "encase6",
        "-C", "case-1", "-D", "test image", "-E", "EV-1", "-e", "examiner", "-N", "none", raw_path,
    ], check=True, capture_output=True)
    return target + ".E01"
