import argparse
import base64
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import secrets
import shutil
import sqlite3
import sys
import tempfile
import uuid
from pathlib import Path, PurePosixPath

import boto3
from boto3.s3.transfer import TransferConfig
from botocore.config import Config
from botocore.exceptions import ClientError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from database import get_audit_chain_heads


BASE_DIR = Path(os.environ.get("AI_DFIR_DATA_DIR", Path(__file__).resolve().parent)).resolve()
MANIFEST_NAME = "manifest.bin"
FORMAT_VERSION = 2
NONCE_BYTES = 12
TAG_BYTES = 16
CHUNK_BYTES = 1024 * 1024


class BackupError(Exception):
    pass


def configured():
    return all(os.environ.get(name) for name in (
        "AI_DFIR_S3_BUCKET", "AI_DFIR_S3_ACCESS_KEY", "AI_DFIR_S3_SECRET_KEY",
        "AI_DFIR_BACKUP_SIGNING_KEY",
    )) and bool(_encryption_key_value())


def _encryption_key_value():
    return os.environ.get("AI_DFIR_BACKUP_ENCRYPTION_KEY") or os.environ.get("AI_DFIR_S3_SSE_KEY", "")


def _configuration():
    required = (
        "AI_DFIR_S3_BUCKET",
        "AI_DFIR_S3_ACCESS_KEY",
        "AI_DFIR_S3_SECRET_KEY",
        "AI_DFIR_BACKUP_SIGNING_KEY",
    )
    missing = [name for name in required if not os.environ.get(name)]
    if not _encryption_key_value():
        missing.append("AI_DFIR_BACKUP_ENCRYPTION_KEY")
    if missing:
        raise BackupError(f"Missing required backup configuration: {', '.join(missing)}")
    try:
        encryption_key = base64.b64decode(_encryption_key_value(), validate=True)
    except (ValueError, TypeError) as exc:
        raise BackupError("AI_DFIR_BACKUP_ENCRYPTION_KEY must be base64 encoding of 32 random bytes.") from exc
    if len(encryption_key) != 32:
        raise BackupError("AI_DFIR_BACKUP_ENCRYPTION_KEY must decode to exactly 32 bytes.")
    signing_key = os.environ["AI_DFIR_BACKUP_SIGNING_KEY"].encode("utf-8")
    if len(signing_key) < 32:
        raise BackupError("AI_DFIR_BACKUP_SIGNING_KEY must contain at least 32 bytes.")
    return encryption_key, signing_key


def _client():
    endpoint = os.environ.get("AI_DFIR_S3_ENDPOINT", "").strip() or None
    return boto3.client(
        "s3",
        endpoint_url=endpoint,
        region_name=os.environ.get("AI_DFIR_S3_REGION", "us-east-1"),
        aws_access_key_id=os.environ["AI_DFIR_S3_ACCESS_KEY"],
        aws_secret_access_key=os.environ["AI_DFIR_S3_SECRET_KEY"],
        config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 5}),
    )


class _EncryptingReader:
    """Stream a file as nonce || AES-256-GCM ciphertext || tag without a plaintext copy."""

    def __init__(self, path, key, associated_data):
        self._source = open(path, "rb")
        nonce = secrets.token_bytes(NONCE_BYTES)
        self._encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
        self._encryptor.authenticate_additional_data(associated_data)
        self._buffer = bytearray(nonce)
        self._finished = False

    def read(self, size=-1):
        while not self._finished and (size is None or size < 0 or len(self._buffer) < size):
            chunk = self._source.read(CHUNK_BYTES)
            if chunk:
                self._buffer += self._encryptor.update(chunk)
            else:
                self._buffer += self._encryptor.finalize() + self._encryptor.tag
                self._finished = True
        if size is None or size < 0:
            size = len(self._buffer)
        data = bytes(self._buffer[:size])
        del self._buffer[:size]
        return data

    def close(self):
        self._source.close()


def _encrypt_bytes(data, key, associated_data):
    nonce = secrets.token_bytes(NONCE_BYTES)
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(associated_data)
    return nonce + encryptor.update(data) + encryptor.finalize() + encryptor.tag


def _decrypt_stream(body, key, associated_data, output):
    """Decrypt an object stream into output; returns (size, sha256) of the plaintext."""
    nonce = body.read(NONCE_BYTES)
    if len(nonce) != NONCE_BYTES:
        raise BackupError("A backup object is truncated.")
    decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).decryptor()
    decryptor.authenticate_additional_data(associated_data)
    digest = hashlib.sha256()
    size = 0
    pending = b""
    for block in iter(lambda: body.read(CHUNK_BYTES), b""):
        pending += block
        if len(pending) > TAG_BYTES:
            plaintext = decryptor.update(pending[:-TAG_BYTES])
            pending = pending[-TAG_BYTES:]
            output.write(plaintext)
            digest.update(plaintext)
            size += len(plaintext)
    if len(pending) != TAG_BYTES:
        raise BackupError("A backup object is truncated.")
    try:
        plaintext = decryptor.finalize_with_tag(pending)
    except InvalidTag as exc:
        raise BackupError("A backup object failed authenticated decryption.") from exc
    output.write(plaintext)
    digest.update(plaintext)
    return size + len(plaintext), digest.hexdigest()


def _sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(CHUNK_BYTES), b""):
            digest.update(block)
    return digest.hexdigest()


def _snapshot_database(source, destination):
    with closing(sqlite3.connect(source)) as source_connection:
        with closing(sqlite3.connect(destination)) as destination_connection:
            source_connection.backup(destination_connection)


def _audit_anchor(database_path):
    if not database_path.is_file():
        return {}
    try:
        return get_audit_chain_heads(str(database_path))
    except sqlite3.OperationalError:
        return {}


def _backup_files(root):
    items = []
    database = root / "ai_dfir.sqlite3"
    if database.is_file():
        items.append((database, "ai_dfir.sqlite3"))
    for dirname in ("uploads", "reports"):
        base = root / dirname
        if not base.exists():
            continue
        for path in sorted(base.rglob("*")):
            if path.is_symlink():
                raise BackupError(f"Refusing to back up a symbolic link: {path}")
            if path.is_file():
                items.append((path, path.relative_to(root).as_posix()))
    return items


def _ensure_bucket(client, bucket):
    try:
        client.head_bucket(Bucket=bucket)
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code", ""))
        if code not in {"404", "NoSuchBucket", "NotFound"}:
            raise BackupError(f"Cannot access configured object-storage bucket: {code}") from exc
        region = os.environ.get("AI_DFIR_S3_REGION", "us-east-1")
        if region == "us-east-1":
            client.create_bucket(Bucket=bucket)
        else:
            client.create_bucket(
                Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": region}
            )


def _canonical(manifest):
    return json.dumps(manifest, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")


def create_backup(root=BASE_DIR):
    """Upload an encrypted, signed snapshot; returns (backup_id, file_count, audit_anchor)."""
    encryption_key, signing_key = _configuration()
    client = _client()
    bucket = os.environ["AI_DFIR_S3_BUCKET"]
    backup_id = uuid.uuid4().hex
    prefix = f"ai-dfir/{backup_id}"
    transfer_config = TransferConfig(
        multipart_threshold=64 * 1024 * 1024,
        multipart_chunksize=64 * 1024 * 1024,
        max_concurrency=2,
        use_threads=True,
    )
    _ensure_bucket(client, bucket)
    root = Path(root)
    with tempfile.TemporaryDirectory(prefix="ai-dfir-backup-") as temporary:
        snapshot_path = Path(temporary) / "ai_dfir.sqlite3"
        original_database = root / "ai_dfir.sqlite3"
        if original_database.is_file():
            _snapshot_database(original_database, snapshot_path)
        anchor = _audit_anchor(snapshot_path)
        backup_items = [
            (snapshot_path, relative) if relative == "ai_dfir.sqlite3" else (path, relative)
            for path, relative in _backup_files(root)
        ]
        entries = []
        for index, (path, relative) in enumerate(backup_items):
            key = f"{prefix}/data/{index:08d}"
            size = path.stat().st_size
            digest = _sha256(path)
            reader = _EncryptingReader(path, encryption_key, key.encode("ascii"))
            try:
                client.upload_fileobj(reader, bucket, key, Config=transfer_config)
            finally:
                reader.close()
            entries.append({"path": relative, "key": key, "size_bytes": size, "sha256": digest})
        manifest = {
            "format": FORMAT_VERSION,
            "backup_id": backup_id,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "encryption": "AES-256-GCM (client side)",
            "files": entries,
            "audit_anchor": anchor,
        }
        signed = {**manifest, "hmac_sha256": hmac.new(signing_key, _canonical(manifest), hashlib.sha256).hexdigest()}
        manifest_key = f"{prefix}/{MANIFEST_NAME}"
        client.put_object(
            Bucket=bucket,
            Key=manifest_key,
            Body=_encrypt_bytes(_canonical(signed), encryption_key, manifest_key.encode("ascii")),
            ContentType="application/octet-stream",
        )
    return backup_id, len(entries), anchor


def _validated_manifest(client, bucket, backup_id, encryption_key, signing_key):
    if not backup_id or len(backup_id) != 32 or any(character not in "0123456789abcdef" for character in backup_id):
        raise BackupError("Backup ID must be a lowercase hexadecimal ID from a backup listing.")
    key = f"ai-dfir/{backup_id}/{MANIFEST_NAME}"
    try:
        response = client.get_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        raise BackupError("The requested backup manifest is unavailable.") from exc
    plaintext = _BytesSink()
    _decrypt_stream(response["Body"], encryption_key, key.encode("ascii"), plaintext)
    try:
        manifest = json.loads(plaintext.getvalue())
        signature = manifest.pop("hmac_sha256")
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise BackupError("The backup manifest is invalid.") from exc
    expected = hmac.new(signing_key, _canonical(manifest), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(str(signature), expected):
        raise BackupError("Backup manifest signature verification failed.")
    if manifest.get("format") != FORMAT_VERSION or manifest.get("backup_id") != backup_id:
        raise BackupError("The backup manifest version or identity is invalid.")
    if not isinstance(manifest.get("files"), list) or not isinstance(manifest.get("audit_anchor"), dict):
        raise BackupError("The backup manifest does not contain a file list and audit anchor.")
    return manifest


class _BytesSink:
    def __init__(self):
        self._parts = []

    def write(self, data):
        self._parts.append(data)

    def getvalue(self):
        return b"".join(self._parts)


def read_manifest(backup_id):
    encryption_key, signing_key = _configuration()
    return _validated_manifest(
        _client(), os.environ["AI_DFIR_S3_BUCKET"], backup_id, encryption_key, signing_key
    )


def restore_backup(backup_id, destination):
    encryption_key, signing_key = _configuration()
    client = _client()
    bucket = os.environ["AI_DFIR_S3_BUCKET"]
    destination = Path(destination).resolve()
    if destination.exists():
        raise BackupError("Restore destination must not already exist.")
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(
        prefix=f".{destination.name}-restore-", dir=destination.parent
    )).resolve()
    try:
        files = _validated_manifest(
            client, bucket, backup_id, encryption_key, signing_key
        )["files"]
        for entry in files:
            relative = entry.get("path")
            key = entry.get("key")
            if (not isinstance(relative, str) or not isinstance(key, str)
                    or not key.startswith(f"ai-dfir/{backup_id}/data/")):
                raise BackupError("The backup contains an invalid file entry.")
            relative_path = PurePosixPath(relative)
            if relative_path.is_absolute() or any(part in {"", ".", ".."} for part in relative_path.parts):
                raise BackupError("The backup contains an unsafe destination path.")
            target = staging.joinpath(*relative_path.parts).resolve()
            if not target.is_relative_to(staging):
                raise BackupError("The backup contains an unsafe destination path.")
            target.parent.mkdir(parents=True, exist_ok=True)
            try:
                response = client.get_object(Bucket=bucket, Key=key)
            except ClientError as exc:
                raise BackupError(f"A backup object is unavailable: {relative}") from exc
            with target.open("xb") as output:
                size, digest = _decrypt_stream(response["Body"], encryption_key, key.encode("ascii"), output)
            if size != entry.get("size_bytes") or not hmac.compare_digest(
                digest, str(entry.get("sha256", ""))
            ):
                raise BackupError(f"Restored file failed integrity verification: {relative}")
        os.replace(staging, destination)
        return len(files)
    finally:
        if staging.exists():
            shutil.rmtree(staging)


def list_backups():
    _configuration()
    client = _client()
    bucket = os.environ["AI_DFIR_S3_BUCKET"]
    backup_ids = []
    arguments = {"Bucket": bucket, "Prefix": "ai-dfir/", "Delimiter": "/"}
    while True:
        response = client.list_objects_v2(**arguments)
        backup_ids += [
            prefix["Prefix"].split("/")[1]
            for prefix in response.get("CommonPrefixes", [])
            if prefix["Prefix"].split("/")[-2].isalnum()
        ]
        if not response.get("IsTruncated"):
            return backup_ids
        arguments["ContinuationToken"] = response["NextContinuationToken"]


def main():
    parser = argparse.ArgumentParser(
        description="Create and restore client-side encrypted, signed AI-DFIR backups."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("create", help="Snapshot the database, evidence, and reports to S3.")
    commands.add_parser("list", help="List backup IDs in the configured bucket.")
    restore = commands.add_parser("restore", help="Restore a backup to a new directory.")
    restore.add_argument("backup_id")
    restore.add_argument("destination")
    args = parser.parse_args()
    try:
        if args.command == "create":
            backup_id, count, anchor = create_backup()
            print(f"Backup complete: {backup_id} ({count} files, audit chains of {len(anchor)} case(s) anchored)")
        elif args.command == "list":
            for backup_id in list_backups():
                print(backup_id)
        else:
            count = restore_backup(args.backup_id, args.destination)
            print(f"Restore complete: {count} files written to {args.destination}")
    except (BackupError, ClientError, OSError, sqlite3.Error) as exc:
        print(f"Backup operation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
