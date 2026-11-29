"""The limits of the tar reader that no sample can reach at their real size (16 GB unpacked, a
million entries), reached with the limit patched down; the reason the form finding gives; and the
name of the file not deciding."""
import pytest

from conftest import finding_keys
from samples import LONG_FILM, LONG_FILM_BYTES, SAMPLES_BY_NAME, UPLOADS, long_film_ending_in_php, pax_header, tar_site_with, unchecked
from tarcraft import PAX_GLOBAL, TarMember, pax_record

TAR_ARCHIVE = "scanner/tar-archive.js"
ENGINE = "scanner/engine.js"
SMALL_UNPACK_LIMIT_BYTES = 1024 * 1024
SMALL_UNPACK_LIMIT = {TAR_ARCHIVE: (
    "export const TAR_UNPACKED_LIMIT_BYTES = 16 * 1024 * 1024 * 1024;",
    f"export const TAR_UNPACKED_LIMIT_BYTES = {SMALL_UNPACK_LIMIT_BYTES};",
)}
FEW_ENTRIES = 3
FEW_ENTRIES_LIMIT = {ENGINE: (
    "opened = await openTar(file, packing, { maxEntries: MAX_ENTRIES, alive });",
    f"opened = await openTar(file, packing, {{ maxEntries: {FEW_ENTRIES}, alive }});",
)}


def test_unpacking_stops_at_the_limit_and_says_so(scan_patched):
    """Past the limit nothing more is unpacked: the film is cut there, so its data (and the PHP at
    its end) is never reached, and the archive is said to unpack to more than was checked."""
    # The film must reach past the patched limit, or nothing is cut.
    assert LONG_FILM_BYTES > SMALL_UNPACK_LIMIT_BYTES
    archive = tar_site_with(TarMember(LONG_FILM, long_film_ending_in_php()), packed=True)()
    report = scan_patched(archive, SMALL_UNPACK_LIMIT)
    assert finding_keys(report) == {unchecked("tar.gzip_too_large"), unchecked("zip.entry_unreadable", LONG_FILM)}


def test_too_many_entries_stop_the_scan(scan_patched):
    report = scan_patched(tar_site_with()(), FEW_ENTRIES_LIMIT)
    assert finding_keys(report) == {unchecked("tar.too_many_entries")}
    assert report["completed"] is False


def test_a_nested_archive_not_opened_says_why(scan):
    """A gzip holding no tar is a format the scanner does not open; a tar that cannot be listed is damaged."""
    found = scan(SAMPLES_BY_NAME["nested_gzip_without_tar"].build())["findings"]
    assert [entry["params"]["reason"] for entry in found if entry["rule"] == "archive.not_opened"] == ["format"]
    found = scan(SAMPLES_BY_NAME["archive_signature[tar]"].build())["findings"]
    reasons = {entry["path"]: entry["params"]["reason"] for entry in found if entry["rule"] == "archive.not_opened"}
    assert reasons and set(reasons.values()) == {"damaged"}


def form_reason(report: dict) -> str:
    """The reason of the archive's tar.unusual_form finding."""
    reasons = [entry["params"]["reason"] for entry in report["findings"] if entry["rule"] == "tar.unusual_form"]
    assert len(reasons) == 1
    return reasons[0]


@pytest.mark.parametrize("sample", ["tar_gnu_sparse", "tar_gnu_sparse_extended", "tar_pax_sparse"])
def test_a_sparse_file_is_named_as_the_reason(scan, sample):
    assert form_reason(scan(SAMPLES_BY_NAME[sample].build())) == "sparse"


SPARSE_MAJOR = pax_record("GNU.sparse.major", "1")
NOT_ONLY_SPARSE = {
    # A key no honest writer puts beside the sparse ones.
    "unknown_key": (pax_header(SPARSE_MAJOR + pax_record("SCHILY.realsize", "20971520")), "pax_key"),
    # GNU's sparse keys belong to one file, never to a global header.
    "global": (pax_header(SPARSE_MAJOR, type_flag=PAX_GLOBAL), "pax_key"),
    "empty_name": (pax_header(SPARSE_MAJOR + pax_record("GNU.sparse.name", "")), "pax_value"),
    "repeated_path": (pax_header(SPARSE_MAJOR + pax_record("path", "a.txt") + pax_record("path", "b.txt")), "pax_records"),
}


@pytest.mark.parametrize("case", NOT_ONLY_SPARSE)
def test_sparse_keys_do_not_cover_another_departure(scan, case):
    header, reason = NOT_ONLY_SPARSE[case]
    report = scan(tar_site_with(header, TarMember(UPLOADS + "notes-sparse.txt", b"plain text\n"))())
    assert form_reason(report) == reason


def test_the_name_does_not_decide_the_format(scan):
    """A .tar.gz named like a photo is still read as one."""
    sample = SAMPLES_BY_NAME["tar_gz_dropper"]
    report = scan(sample.build(), name="holiday.jpg")
    assert finding_keys(report) == set(sample.expected)
