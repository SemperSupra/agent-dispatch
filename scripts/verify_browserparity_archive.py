"""Bounded archive transport adapter for R21; not native run admission.
Caller obtains archive digest and stream digest from separate trusted custody.
"""
import hashlib
import io
from pathlib import Path
import re
import stat
import tempfile
import zipfile
import zlib
import verify_browserparity_stream as stream

MAX_ARCHIVE = 64 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_STDERR = 256 * 1024
RAW = re.compile(r'raw/[0-9a-f]{32}-[0-9a-f]{32}-(before|after)-(dom\.html|ax\.txt|pixels\.png)\Z')


def check_archive_identity(archive_bytes, trusted_archive_sha256):
    require = stream.require
    require(type(archive_bytes) is bytes and 0 < len(archive_bytes) <= MAX_ARCHIVE, 'ARCHIVE_SIZE')
    require(stream.ident(trusted_archive_sha256, stream.HEX64) and
            hashlib.sha256(archive_bytes).hexdigest() == trusted_archive_sha256, 'ARCHIVE_DIGEST')


def checked_inventory(z):
    require = stream.require
    entries = z.infolist()
    require(len(entries) == 98, 'ARCHIVE_COUNT')
    seen = set(); total = 0
    # Preflight the complete inventory before any member is unpacked.
    for i in entries:
        n = i.filename
        require(i.orig_filename == n and n not in seen, 'ARCHIVE_DUPLICATE_OR_NUL')
        seen.add(n)
        require(n in ('stream.jsonl', 'stderr.txt') or RAW.fullmatch(n), 'ARCHIVE_NAME')
        mode = stat.S_IFMT(i.external_attr >> 16)
        require(not i.is_dir() and mode in (0, stat.S_IFREG) and not i.flag_bits & 1 and
                i.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED), 'ARCHIVE_TYPE')
        cap = stream.MAX_STREAM if n == 'stream.jsonl' else MAX_STDERR if n == 'stderr.txt' else stream.MAX_RAW
        require(0 <= i.file_size <= cap and (i.file_size > 0 or n == 'stderr.txt'), 'ARCHIVE_MEMBER_SIZE')
        total += i.file_size
        require(total <= MAX_TOTAL, 'ARCHIVE_TOTAL_SIZE')
    require({'stream.jsonl', 'stderr.txt'} <= seen, 'ARCHIVE_REQUIRED')
    return entries, total


def read_member(z, i):
    with z.open(i) as fh:
        raw = fh.read(i.file_size + 1)
        stream.require(len(raw) == i.file_size and not fh.read(1), 'ARCHIVE_MEMBER_LENGTH')
    return raw


def pin_stream_from_bound_archive(archive_bytes, *, trusted_archive_sha256):
    """Derive a stream pin from independently retrieved provider-bound bytes.

    This is custody, not semantic acceptance or an independent observation.
    Caller must authenticate the archive pin and retain the evidence snapshot.
    The evaluator still requires explicit pins and verifies every raw member.
    """
    check_archive_identity(archive_bytes, trusted_archive_sha256)
    try:
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as z:
            entries, _ = checked_inventory(z)
            by_name = {i.filename: i for i in entries}
            data = read_member(z, by_name['stream.jsonl'])
            stream.require(not read_member(z, by_name['stderr.txt']), 'ARCHIVE_STDERR_NONEMPTY')
            return hashlib.sha256(data).hexdigest()
    except (zipfile.BadZipFile, RuntimeError, OSError, NotImplementedError, EOFError, zlib.error) as e:
        raise stream.Denied('ARCHIVE_INVALID') from e


def evaluate(archive_bytes, *, trusted_archive_sha256, trusted_stream_sha256, trusted_run_scope):
    require = stream.require
    require(stream.ident(trusted_run_scope, stream.HEX32), 'RUN_SCOPE_INVALID')
    check_archive_identity(archive_bytes, trusted_archive_sha256)
    try:
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as z, tempfile.TemporaryDirectory() as td:
            entries, total = checked_inventory(z)
            root = Path(td) / 'raw'; root.mkdir()
            data = None
            for i in entries:
                # No extract/extractall: only verified names; enforce actual bytes too.
                raw = read_member(z, i)
                if i.filename == 'stream.jsonl':
                    data = raw
                elif i.filename == 'stderr.txt':
                    require(not raw, 'ARCHIVE_STDERR_NONEMPTY')
                else:
                    with (root / i.filename.split('/')[1]).open('xb') as fh:
                        fh.write(raw)
            result = stream.evaluate(data, root, trusted_stream_sha256=trusted_stream_sha256)
            require(result['run_scope'] == trusted_run_scope, 'RUN_SCOPE_MISMATCH')
            return {'classification': 'PASS', 'archive_sha256': trusted_archive_sha256,
                    'archive_members': len(entries), 'uncompressed_bytes': total,
                    'stream_verdict': result}
    except (zipfile.BadZipFile, RuntimeError, OSError, NotImplementedError, EOFError, zlib.error) as e:
        raise stream.Denied('ARCHIVE_INVALID') from e
