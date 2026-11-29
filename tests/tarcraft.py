"""Tar archives built header by header, so that a test can write what no honest tool writes.

A `TarMember` is one header and its data. Its fields are written as given, so a member can declare
data on a symlink, carry a wrong checksum or a size field nobody can read. `craft_tar` joins the
members and the end marker; `with_gzip` packs the result the way `tar czf` does.
"""
import gzip
from dataclasses import dataclass

from zipcraft import Member

BLOCK = 512
END_MARKER = b"\x00" * (2 * BLOCK)
FILE = b"0"
HARD_LINK = b"1"
SYMLINK = b"2"
CHARACTER_DEVICE = b"3"
DIRECTORY = b"5"


@dataclass(frozen=True)
class TarMember:
    name: str
    body: bytes = b""
    type_flag: bytes = FILE
    link: str = ""
    # Written instead of the octal size of `body` (12 bytes).
    size_field: bytes | None = None
    checksum_shift: int = 0


def header(member: TarMember) -> bytes:
    name = member.name.encode()
    if len(name) > 100:
        raise ValueError(f"name longer than a ustar name field: {member.name}")
    block = bytearray(BLOCK)
    block[0:len(name)] = name
    block[100:108] = b"0000644\x00"
    block[108:116] = b"0000000\x00"
    block[116:124] = b"0000000\x00"
    block[124:136] = member.size_field if member.size_field is not None else f"{len(member.body):011o}\x00".encode()
    block[136:148] = b"00000000000\x00"
    block[156:157] = member.type_flag
    link = member.link.encode()
    block[157:157 + len(link)] = link
    block[257:263] = b"ustar\x00"
    block[263:265] = b"00"
    block[148:156] = b" " * 8
    checksum = sum(block) + member.checksum_shift
    block[148:156] = f"{checksum:06o}\x00 ".encode()
    return bytes(block)


def record(member: TarMember) -> bytes:
    """The header and its data padded to whole blocks."""
    return header(member) + member.body + b"\x00" * (-len(member.body) % BLOCK)


PAX = b"x"
PAX_SOLARIS = b"X"
PAX_GLOBAL = b"g"
GNU_LONG_NAME = b"L"


def pax_record(key: str, value: str, length_text: str = "{}") -> bytes:
    """One "<length> key=value\\n" record whose length counts the whole record. `length_text`
    writes that length in another form ("{:#x}" gives "0x2b"), still the right number, which a
    lax reader accepts and the real tar programs reject."""
    body = f" {key}={value}\n".encode()
    length = len(body) + 1
    while len(length_text.format(length)) + len(body) != length:
        length = len(length_text.format(length)) + len(body)
    return length_text.format(length).encode() + body


def pax_raw(after_length: bytes) -> bytes:
    """A record whose bytes after the length are given as they are (two blanks, a NUL in the key,
    a byte order mark), with the length that counts them."""
    length = len(after_length) + 1
    while len(str(length)) + len(after_length) != length:
        length = len(str(length)) + len(after_length)
    return str(length).encode() + after_length


GNU_MAGIC = b"ustar  \x00"
GNU_SPARSE = b"S"
# Old GNU sparse layout: four (offset, length) pairs of 12 octal bytes from 386 in the header,
# 21 in each extension block; a byte after them says whether another extension block follows.
SPARSE_IN_HEADER = 4
SPARSE_IN_EXTENSION = 21
SPARSE_PAIR_BYTES = 24
SPARSE_MAP_AT = 386
IS_EXTENDED_AT = 482
REAL_SIZE_AT = 483
REAL_SIZE_BYTES = 12
EXTENSION_IS_EXTENDED_AT = 504
MAGIC_AT = 257
CHECKSUM_AT = 148
CHECKSUM_BYTES = 8


def gnu_sparse_record(name: str, stretches: list[tuple[int, bytes]], real_size: int) -> bytes:
    """A sparse file as GNU tar -S --format=gnu writes it: the header with the start of the map,
    extension blocks for the rest, then the data of each stretch. The map ends in an empty stretch
    at the real size, which is where GNU tar ends the file. Stretches are whole blocks, as GNU tar
    writes them: GNU tar pads each one to a block on reading and tarfile does not."""
    if any(len(body) % BLOCK for _, body in stretches):
        raise ValueError("a stretch of a GNU sparse file is a whole number of blocks")
    data = b"".join(body for _, body in stretches)
    block = bytearray(header(TarMember(name, data, type_flag=GNU_SPARSE)))
    block[MAGIC_AT:MAGIC_AT + len(GNU_MAGIC)] = GNU_MAGIC
    pairs = [_sparse_pair(at, len(body)) for at, body in [*stretches, (real_size, b"")]]
    head, rest = pairs[:SPARSE_IN_HEADER], pairs[SPARSE_IN_HEADER:]
    block[SPARSE_MAP_AT:SPARSE_MAP_AT + SPARSE_PAIR_BYTES * len(head)] = b"".join(head)
    block[IS_EXTENDED_AT] = 1 if rest else 0
    block[REAL_SIZE_AT:REAL_SIZE_AT + REAL_SIZE_BYTES] = f"{real_size:011o}\x00".encode()
    block[CHECKSUM_AT:CHECKSUM_AT + CHECKSUM_BYTES] = b" " * CHECKSUM_BYTES
    block[CHECKSUM_AT:CHECKSUM_AT + CHECKSUM_BYTES] = f"{sum(block):06o}\x00 ".encode()
    extensions = []
    for start in range(0, len(rest), SPARSE_IN_EXTENSION):
        extension = bytearray(BLOCK)
        chunk = rest[start:start + SPARSE_IN_EXTENSION]
        extension[0:SPARSE_PAIR_BYTES * len(chunk)] = b"".join(chunk)
        extension[EXTENSION_IS_EXTENDED_AT] = 1 if start + SPARSE_IN_EXTENSION < len(rest) else 0
        extensions.append(bytes(extension))
    return bytes(block) + b"".join(extensions) + data


def _sparse_pair(at: int, length: int) -> bytes:
    return f"{at:011o}\x00{length:011o}\x00".encode()


def craft_tar(members: list[TarMember], end: bytes = END_MARKER) -> bytes:
    return b"".join(record(member) for member in members) + end


def from_zip_members(members: list[Member]) -> list[TarMember]:
    """The sample site of samples.py, as files of a tar."""
    return [TarMember(member.name if isinstance(member.name, str) else member.name.decode(), member.body) for member in members]


def with_gzip(archive: bytes) -> bytes:
    return gzip.compress(archive, mtime=0)
