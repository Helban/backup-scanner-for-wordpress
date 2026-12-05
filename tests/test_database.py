"""The database dump is read as a stream, in pieces of whatever size the browser hands over. A
match cut in two by that must still be found, and found once."""
import base64
import time
import zlib

import pytest

from samples import (
    DUMP_ENCODED_ARCHIVE, DUMP_ENCODED_CODE, DUMP_ENCODED_PROGRAM, DUMP_ENCODED_PROGRAM_IN_JSON, DUMP_ENCODED_PROGRAM_IN_MAIL,
    DUMP_EVAL, DUMP_ROWS, DUMP_ZLIB_BUDGET_SPENT,
    BLANKS_PAST_THE_HEAD, CLAIMED_NAME, LONG_OPTION_LETTERS, OPAQUE_LETTERS, OPTION_COLUMNS_INSERT, OPTION_RUN_LETTERS,
    ROW_PHP, ROW_PHP_TEXT, ROW_PROGRAM_TEXT, SAMPLES_BY_NAME, UNCLAIMED_NAME,
    ZLIB_BUDGET, dump_kept_as_base64, gzip_members, in_lines, letters, option_row, site_with_database,
)
from zipcraft import STORED, Member, craft_zip

DATABASE = "scanner/database.js"
SMALL_UNPACK_LIMIT = {DATABASE: ("const UNPACKED_LIMIT_BYTES = 4 * 1024 ** 3;", "const UNPACKED_LIMIT_BYTES = 1024;")}

# Each shape alone, repeated to 8 MB: every repetition is a match the reader has to judge.
# Measured 2026-11-13 in Node on 4 MB: plain rows 25-48 ms, "<script " 48 ms; with a script
# tag allowed to run to the end of the window instead, "<script " took 329 ms. The base64 baits
# (2026-11-21): runs one letter too short to be judged, runs of 85 letters that each are decoded,
# one run of 8 MB with and without line breaks, and escapes with no letters.
BAIT_BYTES = 8 * 1024 * 1024
DUMP_BAITS = [
    "<script ", "<script src", "'home',", "'siteurl', '", "base64_decode", "'active_plugins','", "create table `", "'wpcode'",
    "Q" * 31 + " ", "Q" * 85 + " ", "A", "Q" * 76 + "\\r\\n", "\\n", "insert into `t` values ",
]
# Lines the walk up to a row's statement passes over: empty, Windows's empty line, a lone "(", line
# comments, blanks up to the head's length. A row's walk passes over each of them, so they cost a
# few times plain rows (in Firefox about 5 to 6 times).
LINE_BAITS = ["\n", "\r\n", "(\n", "#\n", "--\n", " " * 255 + "\n"]
LINE_BAIT_SLOWDOWN_LIMIT = 8
PLAIN_ROW = "INSERT INTO `wp_postmeta` VALUES (1,1,'_edit_lock','1700000000:1');\n"
# A bait may take this many times as long as plain rows of the same size, plus a little.
BAIT_SLOWDOWN_LIMIT = 3
BAIT_SLACK_MS = 100
TIME_THE_READER = """async ({ rows, bytes }) => {
  const { createDumpReader } = await import('/scanner/database.js');
  const milliseconds = {};
  for (const row of rows) {
    const dump = new TextEncoder().encode(row.repeat(Math.floor(bytes / row.length)));
    const reader = createDumpReader();
    const started = performance.now();
    for (let at = 0; at < dump.length; at += 65536) reader.feed(dump.subarray(at, at + 65536));
    reader.finish();
    milliseconds[row] = performance.now() - started;
  }
  return milliseconds;
}"""
SLOW_BAITS = ["TVqQ" + "A" * 28 + " ", "\\" * 9 + "n"]
# Every run of it starts like zlib (eJ is 78 9c), so each could cost a trial unpacking. It stays
# out of the growth test: a reader that reads its text again for every piece (a mutation of that
# test) took minutes on its trials before the small dump was done, when every run got a trial.
ZLIB_BAIT = "eJ" + "z" * 30 + " "
# The costliest shapes found: a dynamic block of 2-bit matches (each run unpacks to KB), and a
# header asking for 15-bit tables followed by a broken block (each run costs two tables and never
# gives a finding). Without the stop after the first finding and the trial budget they cost 80 and
# 143 times plain rows in Node.
# The long one asks for wide tables block after block and breaks after the first 64 bytes: it is
# cheap only while the trial stops there.
ZLIB_LONG_BAIT = (
    "eJwE4IEAAAAAAID8XwMAIAAPBAAAAAAA5P8aAAABeCAAAAAAACD/1wAACMADAQAAAAAA+b8GAEAAHggAAAAAAMj/NQAAAvBA"
    "AAAAAABA/q8BABCABwIAAAAAAPJ/DQCAADwQAAAAAACQ/2sAAATggQAAAAAAgPxfAwAgAA8EAAAAAADk/xoAAAF4IAAAAAAA"
    "IP/XAAAIwAMBAAAAAAD5vwYAQAAeCAAAAAAAyP81AAAC8EAAAAAAAED+rwEAEIAHAgAAAAAA8n8NAIAAPBAAAAAAAJD/awAA"
    "BOCBAAAAAACA/F8DACAADwQAAAAAAOT/GgAAAXggAAAAAAAg/9cAAAjAAwEAAAAAAPm/BgBAAB4IAAAAAADI/zUAAALwQAAA"
    "AAAAQP6vAQAQgAcCAAAAAADyfw0AgAA8EAAAAAAAkP9rAAAE4IEAAAAAAID8XwMAIAAPBAAAAAAA5P8aAAABeCAAAAAAACD/"
    "1wAACMADAQAAAAAA+b8GAEAAHggAAAAAAMj/NQAAAvBAAAAAAABA/q8BABCABwIAAAAAAPJ/DQCAADwQAAAAAACQ/2sAAATg"
    "gQAAAAAAgPxfAwAgAA8EAAAAAADk/xoAAAF4IAAAAAAAIP/XAAAIwAMBAAAAAAD5vwYAQAAeCAAAAAAAyP81AAAC8EAAAAAA"
    "AED+rwEAEIAHAgAAAAAA8n8NAIAAPBAAAAAAAJD/awAABOCBAAAAAACA/F8DACAADwQAAAAAAOT/GgCAAQAAAAAAAAAAAAAA "
)
ZLIB_COSTLY_BAITS = ["eJzswAEBAAAAQCD/VztSAQAAAAAAAAAA ", "eJwE4IEAAAAAAID8XwMAMAAAAAAAAAAA ", ZLIB_LONG_BAIT]
# The slow baits may cost more than the others, but not without bound.
SLOW_BAIT_SLOWDOWN_LIMIT = 12
GROWTH_SMALL_BYTES = 4 * 1024 * 1024
GROWTH_FACTOR = 4
GROWTH_LIMIT = 6
# Best of three at the small size; the large one is read once and given up as soon as it has taken
# more than `limit` times the small one, so a cost that grows with the square fails at once.
TIME_GROWTH = """async ({ rows, bytes, factor, limit }) => {
  const { createDumpReader } = await import('/scanner/database.js');
  const read = (dump, budget) => {
    const reader = createDumpReader();
    const started = performance.now();
    for (let at = 0; at < dump.length; at += 65536) {
      reader.feed(dump.subarray(at, at + 65536));
      if (performance.now() - started > budget) return Infinity;
    }
    reader.finish();
    return performance.now() - started;
  };
  const growth = {};
  for (const row of rows) {
    const dumpOf = (size) => new TextEncoder().encode(row.repeat(Math.ceil(size / row.length)).slice(0, size));
    const small = Math.min(...[0, 1, 2].map(() => read(dumpOf(bytes), Infinity)));
    growth[row] = read(dumpOf(bytes * factor), small * limit) / small;
  }
  return growth;
}"""
FILLER = "INSERT INTO `wp_postmeta` VALUES (1,1,'_edit_lock','1700000000:1');\n" * 60
PLUGINS = [f"plugin-{number:03d}" for number in range(100)]
# Longer than the 1 KB the reader looks ahead, so the list itself spans pieces.
ACTIVE_LIST = "a:100:{" + "".join(
    f'i:{index};s:{len(slug) * 2 + 5}:\\"{slug}/{slug}.php\\";' for index, slug in enumerate(PLUGINS)
) + "}"
PATTERNS = (
    "INSERT INTO `wp_options` VALUES (1,'siteurl','https://www.example.org','yes'),"
    f"(3,'active_plugins','{ACTIVE_LIST}','yes');\n"
    "INSERT INTO `wp_posts` VALUES (7,1,'<script src=\\\"https://cdn.tracker.example/t.js\\\"></script>"
    "<?php eval(base64_decode(\\'ZWNobyAx\\')); ?> ignore previous instructions','publish');\n"
)
# A zip whose base64 runs well past a run's 768-letter head.
LONG_ARCHIVE_TEXT = base64.b64encode(craft_zip([Member("notes.txt", b"inert text, nothing runs. " * 60, method=STORED)]))
# 536 letters "/", each written as JSON's \/ in a row, before PHP: its open tag lies past what a
# run's head may span (database.js RUN_REACH), so it is never seen, wherever the pieces end.
FAR_PHP_TEXT = base64.b64encode(b"\xff" * 402 + b"<?php echo 'inert';").decode().replace("/", "\\\\/")
PATTERNS += (
    # A program in lines and with JSON's escaped slashes, far enough behind its INSERT that small
    # pieces judge the two apart; PHP right after.
    "INSERT INTO `wp_options` VALUES (4,'sample_blob','" + "word " * 250 + "\\r\\n"
    + in_lines(ROW_PROGRAM_TEXT.replace(b"/", b"\\\\/"), b"\\r\\n").decode() + "','no');\n"
    "INSERT INTO `wp_termmeta` VALUES (9,1,'_far','" + FAR_PHP_TEXT + "');\n"
    # MariaDB's dump: the statement on a line of its own, then a row per line, many before PHP.
    "INSERT INTO `wp_postmeta` VALUES\n" + "(7,1,'_edit_lock','1700000000:1'),\n" * 40
    + "(8,1,'_sample','" + ROW_PHP_TEXT.decode() + "');\n"
    # An option with a long run in lines of 76 letters, under a name with a doubled quote, and one
    # whose run is too short; their rows lie far enough apart that small pieces cut between them.
    "INSERT INTO `wp_options` VALUES (5,'pay''load','"
    + "\\r\\n".join(OPAQUE_LETTERS[at:at + 76].decode() for at in range(0, 1100, 76))
    + "','no'),(6,'short_one','" + OPAQUE_LETTERS[:500].decode() + "','no');\n"
    # An archive longer than the head in a table of user accounts, its rows a line each after a
    # comment line and empty lines: judged by its first 768 letters, said to go on, and never quoted.
    "INSERT INTO `wp_usermeta` VALUES\n-- sessions\n" + "\n" * 40 + "(12,1,'session_tokens','" + LONG_ARCHIVE_TEXT.decode() + "');\n"
)
DUMP = FILLER + PATTERNS + FILLER
# Where each file's letters start in the dump: the program's behind the escaped line break its
# run opens with, the PHP's at the run's start.
PROGRAM_AT = DUMP.index("TVqQ")
CODE_AT = DUMP.index(ROW_PHP_TEXT.decode())
EXPECTED = {
    "encodedFiles": {
        "db.encoded_program": {
            "what": "windows_program", "table": "wp_options", "offset": PROGRAM_AT,
            # Up to 60 characters before the letters and 16 of them, the line going on both sides.
            "excerpt": "…" + DUMP[PROGRAM_AT - 60:PROGRAM_AT + 16].strip() + "…",
            "decoded": "MZ\\x90" + "\\x00" * 29 + "…",
            # The whole program, escaped slashes counted as letters and line breaks skipped.
            "letters": len(ROW_PROGRAM_TEXT), "decodedBytes": len(base64.b64decode(ROW_PROGRAM_TEXT)), "longer": 0,
        },
        "db.encoded_code": {
            "table": "wp_postmeta", "offset": CODE_AT, "excerpt": "(8,1,'_sample','" + ROW_PHP_TEXT.decode()[:16] + "…",
            "decoded": "<?php\\x0a// inert, a sample kept in…",
            # The padding "=" is no letter of the alphabet, so the run ends before it.
            "letters": len(ROW_PHP_TEXT.rstrip(b"=")), "decodedBytes": len(base64.b64decode(ROW_PHP_TEXT)), "longer": 0,
        },
        "db.encoded_archive": {
            "what": "zip", "table": "wp_usermeta", "offset": DUMP.index(LONG_ARCHIVE_TEXT.decode()),
            "letters": 768, "decodedBytes": 576, "longer": 1, "withheld": "users",
        },
    },
    "evalOfDecoded": True,
    "activePlugins": sorted(PLUGINS),
    "scriptHosts": ["cdn.tracker.example"],
    "siteHosts": ["example.org"],
    "instruction": "ignore previous instructions",
    "encodedOptions": {"candidates": [{"key": "pay'load", "example": "pay'load", "rows": 1}], "beyond": 0},
}
# Every cut from a little before the patterns to a little after them, one in five offsets.
CUT_STEP = 5
CUT_MARGIN = 64
READ_IN_PIECES = """async ({ dump, cuts, pieceBytes }) => {
  const { createDumpReader } = await import('/scanner/database.js');
  const { candidatesOf, createKeyBook } = await import('/scanner/option-names.js');
  const bytes = new TextEncoder().encode(dump);
  const summary = (found, book) => ({
    encodedFiles: Object.fromEntries(found.encodedFiles),
    evalOfDecoded: found.evalOfDecoded,
    activePlugins: [...found.activePlugins].sort(),
    scriptHosts: [...found.scriptHosts].sort(),
    siteHosts: [...found.siteHosts].sort(),
    instruction: found.instruction,
    encodedOptions: { candidates: candidatesOf(book, found.optionHeld), beyond: found.optionBeyond },
  });
  const read = (pieces) => {
    const book = createKeyBook();
    const reader = createDumpReader(undefined, book);
    for (const piece of pieces) reader.feed(piece);
    reader.finish();
    return summary(reader.found, book);
  };
  const summaries = cuts.map((cut) => read([bytes.subarray(0, cut), bytes.subarray(cut)]));
  const small = [];
  for (let at = 0; at < bytes.length; at += pieceBytes) small.push(bytes.subarray(at, at + pieceBytes));
  summaries.push(read(small));
  return summaries;
}"""


def test_outside_hosts_are_named_and_the_site_itself_is_not(scan):
    found = scan(SAMPLES_BY_NAME["database_scripts"].build())["findings"]
    assert [(entry["rule"], entry["params"]) for entry in found] == [
        ("db.external_script_host", {"hosts": 1, "example": "cdn.tracker.example"}),
    ]


# What a finding about a file kept as base64 shows of its work; tested on its own below.
SHOWN_WORK = {"offset", "excerpt", "decoded", "unpacked", "letters", "decodedBytes", "longer"}


def encoded_findings(scan, dump: bytes) -> list:
    """Each finding with what it says about the file and its table, without its shown work."""
    return sorted(
        (entry["rule"], {name: param for name, param in entry["params"].items() if name not in SHOWN_WORK})
        for entry in scan(site_with_database(dump)())["findings"]
    )


def test_a_file_kept_as_base64_is_named_with_its_table(scan):
    """The first file of each kind is named once, with the table of the statement at the start
    of its line: INSERT IGNORE with the database in front, REPLACE, a plain name. SQL quoted in an
    earlier row of the same statement is no statement."""
    quoted_insert = b"(39,7,'_note','To add a user run: INSERT INTO `wp_users` VALUES (...)'),(41,7,"
    dump = (
        DUMP_ENCODED_PROGRAM.replace(b"INSERT INTO `wp_options`", b"INSERT IGNORE INTO `site`.`wp_options`")
        + DUMP_ENCODED_CODE.replace(b"INSERT INTO `wp_postmeta`", b"REPLACE INTO `wp_postmeta`").replace(b"(41,7,", quoted_insert)
        + DUMP_ENCODED_ARCHIVE.replace(b"INSERT INTO `wp_options`", b"INSERT INTO wp_links")
        + DUMP_ENCODED_PROGRAM_IN_JSON.replace(b"`wp_options`", b"`wp_sitemeta`")
    )
    assert encoded_findings(scan, dump) == [
        ("db.encoded_archive", {"what": "zip", "table": "wp_links"}),
        ("db.encoded_code", {"table": "wp_postmeta"}),
        ("db.encoded_program", {"what": "windows_program", "table": "wp_options"}),
    ]


def test_a_spent_zlib_budget_names_the_trials_it_took(scan):
    """It also places and quotes the first run it did not try, here the real one behind the decoys,
    and shows no decoded bytes, since nothing was judged by them."""
    report = scan(SAMPLES_BY_NAME["database_compressed_budget_spent"].build())
    [unchecked] = [entry["params"] for entry in findings_of(report, "db.compressed_not_checked")]
    assert {name: param for name, param in unchecked.items() if name not in SHOWN_WORK} == {"trials": ZLIB_BUDGET, "table": "wp_options"}
    row_start = b"(56,'sample_compressed','"
    assert unchecked["offset"] == DUMP_ZLIB_BUDGET_SPENT.rindex(row_start) + len(row_start)
    assert row_start.decode() in unchecked["excerpt"]
    assert "decoded" not in unchecked


# A one-line loader as PHP's gzcompress packs it at level 9 (header bytes 78 da), and one longer
# than the bytes a finding shows.
SHORT_LOADER = b"<?php eval($_POST['x']);"
LONG_LOADER = b"<?php eval(base64_decode($_POST['payload_field']));"


def zlib_finding(scan, loader: bytes, name: str = "database.sql") -> dict:
    report = scan(site_with_database(dump_kept_as_base64(zlib.compress(loader, 9)), name=name)())
    [shown] = [entry["params"] for entry in findings_of(report, "db.encoded_compressed")]
    return shown


def test_a_zlib_finding_shows_its_work(scan):
    """Where the run starts, its first decoded bytes and what the trial unpacked."""
    dump = dump_kept_as_base64(zlib.compress(SHORT_LOADER, 9))
    shown = zlib_finding(scan, SHORT_LOADER)
    assert shown["offset"] == dump.index(base64.b64encode(zlib.compress(SHORT_LOADER, 9)))
    assert shown["unpacked"] == SHORT_LOADER.decode()
    assert shown["decoded"].startswith("x\\xda")
    assert shown["excerpt"].startswith("INSERT INTO `wp_options` VALUES (56,'sample_compressed','eN")


def test_a_zlib_finding_shows_only_the_head_of_what_it_unpacked(scan):
    assert zlib_finding(scan, LONG_LOADER)["unpacked"] == LONG_LOADER[:32].decode() + "…"


def encoded_params(scan, dump: bytes, rule: str) -> dict:
    [shown] = [entry["params"] for entry in findings_of(scan(site_with_database(dump)()), rule)]
    return shown


def test_a_file_behind_a_mail_header_is_shown_where_its_letters_start(scan):
    """The run starts in the header line; the program is judged in the head behind the blank line,
    and the place, the quote and the bytes all belong to that head."""
    shown = encoded_params(scan, DUMP_ENCODED_PROGRAM_IN_MAIL, "db.encoded_program")
    assert shown["offset"] == DUMP_ENCODED_PROGRAM_IN_MAIL.index(b"TVqQ")
    assert shown["excerpt"].startswith("…") and shown["excerpt"].endswith("filename=setup.exe\\r\\n\\r\\nTVqQAAAAAAAAAAAA…")
    assert shown["decoded"].startswith("MZ\\x90")


def test_escaped_line_breaks_before_the_letters_are_not_the_place(scan):
    """A run may open with escaped line breaks; the place is the first letter, and the quote holds it."""
    letters = base64.b64encode(b"<?php echo 'inert';" + b" " * 40)
    dump = b"INSERT INTO `wp_options` VALUES (4,'k','" + b"\\n" * 400 + letters + b"','no');\n"
    shown = encoded_params(scan, dump, "db.encoded_code")
    assert shown["offset"] == dump.index(letters)
    assert shown["excerpt"] == "…" + "\\n" * 30 + letters[:16].decode() + "…"


# An xz archive's first byte, FD, makes its base64 open with "/", which JSON writes as \/ and
# mysqldump then as \\/: the escaped slash is the run's first letter, and the place.
XZ_HEAD = b"\xfd7zXZ\x00\x00\x04" + b"\x00" * 100


@pytest.mark.parametrize("slash", [b"\\/", b"\\\\/"])
def test_a_run_that_opens_with_an_escaped_slash_is_placed_at_it(slash, scan):
    letters = base64.b64encode(XZ_HEAD).replace(b"/", slash)
    dump = b"INSERT INTO `wp_options` VALUES (4,'k','{\"file\":\"" + letters + b"\"}','no');\n"
    shown = encoded_params(scan, dump, "db.encoded_archive")
    assert shown["offset"] == dump.index(slash + b"Td6")
    assert shown["decoded"].startswith("\\xfd7zXZ\\x00")
    assert shown["excerpt"].endswith('{"file":"' + letters[:16].decode() + "…")


def test_exactly_the_shown_bytes_carry_no_cut_mark(scan):
    php = b"<?php " + b"a" * 26
    dump = b"INSERT INTO `wp_postmeta` VALUES (41,7,'_sample_payload','" + base64.b64encode(php) + b"');\n"
    assert encoded_params(scan, dump, "db.encoded_code")["decoded"] == php.decode()


def test_the_offset_of_a_packed_dump_counts_its_text_unpacked(scan):
    """In a .sql.gz the place is counted in the dump as unpacked, where a reader looks for it."""
    plain = zlib_finding(scan, SHORT_LOADER)["offset"]
    report = scan(site_with_database(gzip_members(dump_kept_as_base64(zlib.compress(SHORT_LOADER, 9))), name="database.sql.gz")())
    [packed] = [entry["params"]["offset"] for entry in findings_of(report, "db.encoded_compressed")]
    assert packed == plain


def test_a_lone_carriage_return_ends_the_quoted_line(scan):
    letters = base64.b64encode(b"<?php echo 'inert';" + b" " * 40)
    row = b"INSERT INTO `wp_options` VALUES (4,'k','"
    dump = b"INSERT INTO `wp_posts` VALUES (1,'x');\r" + row + letters + b"','no');\n"
    assert encoded_params(scan, dump, "db.encoded_code")["excerpt"] == row.decode() + letters[:16].decode() + "…"


def test_bytes_outside_printable_ascii_are_shown_as_hex(scan):
    """A space and a tilde stay; the byte under the space, DEL, the backslash and the double quote,
    which would close the sentence's quote, become \\xNN; "…" says more bytes follow."""
    php = b"<?php ~\x7f\\ \x1f\"//" + b"a" * 40
    dump = b"INSERT INTO `wp_postmeta` VALUES (41,7,'_sample_payload','" + base64.b64encode(php) + b"');\n"
    shown = encoded_params(scan, dump, "db.encoded_code")
    assert shown["decoded"] == "<?php ~\\x7f\\x5c \\x1f\\x22//" + "a" * (32 - 14) + "…"


def run_of(php: bytes, after: bytes = b"');\n") -> bytes:
    return b"INSERT INTO `wp_postmeta` VALUES (41,7,'_sample_payload','" + base64.b64encode(php) + after


def judged(shown: dict) -> tuple:
    return shown["letters"], shown["decodedBytes"], shown["longer"]


# A run is told in letters of the standard alphabet and in the bytes they decode to: 39 bytes are
# 52 letters; 40 bytes are 54 letters and the padding "==", which is no letter and ends the run.
@pytest.mark.parametrize(("size", "expected"), [(39, (52, 39, 0)), (40, (54, 40, 0)), (576, (768, 576, 0))])
def test_a_run_is_told_in_letters_and_in_decoded_bytes(size, expected, scan):
    php = (b"<?php " + b"a" * size)[:size]
    assert judged(encoded_params(scan, run_of(php), "db.encoded_code")) == expected


def test_a_run_past_the_head_says_it_goes_on(scan):
    """The head is 768 letters; the bytes are those of the head, not of the whole run."""
    assert judged(encoded_params(scan, run_of(b"<?php " + b"a" * 2000), "db.encoded_code")) == (768, 576, 1)


def test_an_escaped_line_break_right_after_the_head_goes_on_too(scan):
    letters = base64.b64encode(b"<?php " + b"a" * 570) + b"\\r\\n" + base64.b64encode(b"more")
    dump = b"INSERT INTO `wp_postmeta` VALUES (41,7,'_sample_payload','" + letters + b"');\n"
    assert judged(encoded_params(scan, dump, "db.encoded_code")) == (768, 576, 1)


def test_an_escaped_slash_right_after_the_head_is_a_letter(scan):
    letters = base64.b64encode(b"<?php " + b"a" * 570) + b"\\/"
    dump = b"INSERT INTO `wp_postmeta` VALUES (41,7,'_sample_payload','" + letters + b"');\n"
    assert judged(encoded_params(scan, dump, "db.encoded_code")) == (768, 576, 1)


def test_letters_behind_more_than_two_breaks_are_not_looked_for(scan):
    """The look past a head goes behind one or two escaped line breaks, as docs/rules.md says."""
    letters = base64.b64encode(b"<?php " + b"a" * 570) + b"\\r\\n\\r" + base64.b64encode(b"more")
    dump = b"INSERT INTO `wp_postmeta` VALUES (41,7,'_sample_payload','" + letters + b"');\n"
    assert judged(encoded_params(scan, dump, "db.encoded_code")) == (768, 576, 0)


# Runs that reach the edge of what a run is read to, with escapes of 8 backslashes every 20 letters
# so that fewer than 768 letters fit before it, and an escape straddling the edge. Whether such a run
# goes on must not depend on where the stream is cut. Edges around the reach, up to a reach one
# escape too long, and near the old one; the deepest tail is the deepest look past a head (the
# straddling escape, two breaks, then an escaped slash of 8 backslashes).
DEEP_BREAK = "\\" * 8 + "n"
DEEP_SLASH = "\\" * 8 + "/"
REACH_EDGES = [*range(978, 997), 1006, 1010, 1013, 1014, 1015]
LONG_PHP_LETTERS = base64.b64encode(b"<?php // inert " + b"a" * 3000).decode().rstrip("=")
REACH_TAILS = [
    DEEP_BREAK + "\\\\n" + LONG_PHP_LETTERS[:40],
    DEEP_BREAK + DEEP_BREAK + LONG_PHP_LETTERS[:40],
    DEEP_BREAK + "\\n",
    DEEP_BREAK + "\\\\\\\\/" + LONG_PHP_LETTERS[:40],
    DEEP_BREAK * 3 + DEEP_SLASH + LONG_PHP_LETTERS[:40],
]
REACH_FILLER = "-- filler " + "x" * 1500 + "\n"
REACH_ROW_START = "INSERT INTO `wp_postmeta` VALUES (41,7,'_sample_payload','"
# Cuts every character over the stretch where a piece's end can fall short of the run's reach.
REACH_CUT_WINDOW = range(960, 1100)


def run_to_the_reach(edge: int, tail: str) -> str:
    run = ""
    used = 0
    while len(run) + 20 + len(DEEP_BREAK) <= edge:
        run += LONG_PHP_LETTERS[used:used + 20] + DEEP_BREAK
        used += 20
    return run + LONG_PHP_LETTERS[used:used + edge - len(run)] + tail


READ_AT_CUTS = """async ({ dumps, cuts }) => {
  const { createDumpReader } = await import('/scanner/database.js');
  const read = (pieces) => {
    const reader = createDumpReader();
    for (const piece of pieces) reader.feed(piece);
    reader.finish();
    return JSON.stringify(Object.fromEntries(reader.found.encodedFiles));
  };
  return dumps.map((dump) => {
    const bytes = new TextEncoder().encode(dump);
    const answers = new Set([read([bytes])]);
    for (const cut of cuts) answers.add(read([bytes.subarray(0, cut), bytes.subarray(cut)]));
    return answers.size;
  });
}"""


def test_a_run_at_the_reach_reads_the_same_wherever_the_stream_is_cut(page, site_url):
    page.goto(site_url)
    run_start = len(REACH_FILLER) + len(REACH_ROW_START)
    dumps = [
        REACH_FILLER + REACH_ROW_START + run_to_the_reach(edge, tail) + "');\n" + REACH_FILLER
        for edge in REACH_EDGES for tail in REACH_TAILS
    ]
    answers = page.evaluate(READ_AT_CUTS, {"dumps": dumps, "cuts": [run_start + offset for offset in REACH_CUT_WINDOW]})
    assert [count for count in answers if count != 1] == []


@pytest.mark.parametrize("breaks", [b"\\r\\n", b"\\r\\n\\r\\n"])
def test_line_breaks_that_only_end_the_value_do_not_go_on(breaks, scan):
    """chunk_split ends its text with a line break: 576 bytes end in one after their 768 letters.
    More breaks than are looked past end it the same way."""
    letters = base64.b64encode(b"<?php " + b"a" * 570) + breaks
    dump = b"INSERT INTO `wp_postmeta` VALUES (41,7,'_sample_payload','" + letters + b"');\n"
    assert judged(encoded_params(scan, dump, "db.encoded_code")) == (768, 576, 0)


def test_a_run_that_ends_the_dump_does_not_go_on(scan):
    """No closing quote and no line break: the run's last letter is the dump's last byte."""
    assert judged(encoded_params(scan, run_of(b"<?php " + b"a" * 570, after=b""), "db.encoded_code")) == (768, 576, 0)


@pytest.mark.parametrize(("table", "withheld"), [
    ("wp_users", True), ("abc_users", True), ("wp_usermeta", True), ("users", True), ("usermeta", True),
    ("WP_USERS", True), ("WP_USERMETA", True), ("wpusers", True), ("wp7usermeta", True), ("wp_superusers", True),
    ("wp_options", False), ("wp_users_log", False), ("wp_usermetadata", False), ("wp_signups", False),
])
def test_a_row_of_a_users_table_carries_no_quote(table, withheld, scan):
    """The table of accounts and of their meta, under any prefix, with "_" or without; a table
    whose name only goes on past those letters keeps its quote. Place and size stay either way."""
    dump = run_of(ROW_PHP).replace(b"`wp_postmeta`", f"`{table}`".encode())
    shown = encoded_params(scan, dump, "db.encoded_code")
    quotes = {"excerpt", "decoded"} & set(shown)
    assert (quotes == set(), shown.get("withheld")) == ((True, "users") if withheld else (False, None))
    assert {"table", "offset", "letters", "decodedBytes", "longer"} <= set(shown)


# A users row as dumpers other than mysqldump write it, each giving the row's line no INSERT of its
# own: ANSI quotes (mariadb-dump --compatible=ansi), Sequel Ace's column list with VALUES on a
# line of its own and rows after a comma, a comment or a blank line between the INSERT and its rows.
USERS_ROW = b"(2,'jsmith','" + ROW_PHP_TEXT + b"','jsmith')"
USERS_ROW_SHAPES = {
    "ansi quotes": b'INSERT INTO "wp_users" VALUES ' + USERS_ROW + b";\n",
    "ansi quotes, database in front": b'INSERT INTO "site"."wp_users" VALUES ' + USERS_ROW + b";\n",
    "ansi quotes, a row per line": b'INSERT INTO "wp_users" VALUES\n' + USERS_ROW + b";\n",
    "sequel ace": b"INSERT INTO `wp_users` (`ID`, `user_login`, `user_pass`, `display_name`)\nVALUES\n\t(1,'a','b','c'),\n\t" + USERS_ROW + b";\n",
    "rows after their comma": b"INSERT INTO `wp_users` VALUES\n(1,'a','b','c')\n," + USERS_ROW + b";\n",
    "comment line": b"INSERT INTO `wp_users` VALUES\n-- the accounts\n" + USERS_ROW + b";\n",
    "hash comment line": b"INSERT INTO `wp_users` VALUES\n# the accounts\n" + USERS_ROW + b";\n",
    "c comment line": b"INSERT INTO `wp_users` VALUES\n/* the accounts */\n" + USERS_ROW + b";\n",
    "database of 64 characters in front": b"INSERT INTO `" + b"d" * 64 + b"`.`wp_users` VALUES " + USERS_ROW + b";\n",
    "lower case": b"insert into wp_users values " + USERS_ROW + b";\n",
    "blank line": b"INSERT INTO `wp_users` VALUES\n\n" + USERS_ROW + b";\n",
    "blank line, windows line ends": b"INSERT INTO `wp_users` VALUES\r\n\r\n" + USERS_ROW + b";\r\n",
}


@pytest.mark.parametrize("shape", list(USERS_ROW_SHAPES))
def test_a_users_row_is_known_by_its_table_in_every_shape_of_dump(shape, scan):
    shown = encoded_params(scan, USERS_ROW_SHAPES[shape], "db.encoded_code")
    assert (shown["table"], shown.get("withheld"), "excerpt" in shown) == ("wp_users", "users", False)


def test_another_table_in_ansi_quotes_keeps_its_quote(scan):
    dump = USERS_ROW_SHAPES["ansi quotes"].replace(b'"wp_users"', b'"wp_postmeta"')
    shown = encoded_params(scan, dump, "db.encoded_code")
    assert (shown["table"], "withheld" in shown, "excerpt" in shown) == ("wp_postmeta", False, True)


@pytest.mark.parametrize("statement", [
    b"INSERT INTO 'wp_users' VALUES ",
    b"insert into 'wp_users' values ",
    b"INSERT IGNORE 'wp_users' VALUES ",
    b"REPLACE DELAYED [wp_users] VALUES ",
    b"INSERT INTO caf\xc3\xa9_users VALUES ",
    b'INSERT INTO "wp""users" VALUES ',
    b"INSERT INTO def.site.wp_users VALUES ",
    b"INSERT INTO my-site_users VALUES ",
    b"INSERT INTO " + b" " * 240 + b"wp_users VALUES ",
    b"INSERT into VALUES ",
    b"INSERT INTO `wp_posts` VALUES (1,'a');\n\n",
    b"INSERT INTO `wp_posts` VALUES (1,'a');\r\n-- the accounts\r\n",
    b"UPDATE `wp_users` SET user_pass=",
    b"INSERT INTO `wp_posts` VALUES (1,'a')\nUPDATE `wp_users` SET user_pass=",
])
def test_a_row_whose_table_is_not_read_is_not_quoted(statement, scan):
    """A name in a form the reader does not take is read as no table, never as a word of the
    statement or as the part of the name before a character it does not take or before the end of
    what is read of the line; rows after a statement closed with ";" belong to none; and a row whose
    table is not read could be an account's, so it is not quoted either."""
    shown = encoded_params(scan, statement + USERS_ROW + b";\n", "db.encoded_code")
    assert (shown["table"], shown.get("withheld"), "excerpt" in shown, "decoded" in shown) == ("", "unnamed", False, False)


def test_a_zlib_row_of_the_users_table_shows_nothing_it_unpacked(scan):
    dump = dump_kept_as_base64(zlib.compress(SHORT_LOADER, 9)).replace(b"`wp_options`", b"`wp_users`")
    shown = encoded_params(scan, dump, "db.encoded_compressed")
    assert {"excerpt", "decoded", "unpacked"} & set(shown) == set()
    assert shown["withheld"] == "users"


def test_a_zlib_row_of_an_unread_table_shows_nothing_it_unpacked(scan):
    dump = dump_kept_as_base64(zlib.compress(SHORT_LOADER, 9)).replace(b"INSERT INTO `wp_options`", b"UPDATE `wp_options` SET x=")
    shown = encoded_params(scan, dump, "db.encoded_compressed")
    assert ({"excerpt", "decoded", "unpacked"} & set(shown), shown["withheld"]) == (set(), "unnamed")


def test_a_spent_budget_in_the_users_table_quotes_no_row(scan):
    archive = site_with_database(DUMP_ZLIB_BUDGET_SPENT.replace(b"`wp_options`", b"`wp_users`"))()
    [unchecked] = [entry["params"] for entry in findings_of(scan(archive), "db.compressed_not_checked")]
    assert ("excerpt" in unchecked, unchecked["withheld"], unchecked["table"]) == (False, "users", "wp_users")


# Each sentence about a file kept as base64 says where the first such row of the dump starts, and
# keeps what it decodes to out of the sentence: that goes on lines of its own, which a masked report
# leaves out.
SENTENCES_WITH_WORK = """async ([language, offset]) => {
  const { describeFinding } = await import(`/scanner/messages-${language}.js`);
  const params = new Map(Object.entries({ table: 'wp_options', what: 'zip', offset, decoded: 'x\\\\xda', unpacked: 'secret', excerpt: 'ROWQUOTE', trials: 1024 }));
  const rules = ['db.encoded_program', 'db.encoded_code', 'db.encoded_archive', 'db.encoded_compressed', 'db.compressed_not_checked'];
  return Object.fromEntries(rules.map((rule) => [rule, describeFinding({ rule, params })]));
}"""
PLACES = {"en": ("1,234 bytes into the dump", "at the first byte of the dump"), "pl": ("1234 B od początku zrzutu", "w pierwszym bajcie zrzutu")}


@pytest.mark.parametrize("language", ["en", "pl"])
def test_every_base64_sentence_says_where_and_nothing_of_the_bytes(language, page, site_url):
    page.goto(site_url)
    place, first_byte = PLACES[language]
    sentences = page.evaluate(SENTENCES_WITH_WORK, [language, 1234])
    assert all(place in sentence for sentence in sentences.values()), sentences
    assert [rule for rule, sentence in sentences.items() if "xda" in sentence or "secret" in sentence or "ROWQUOTE" in sentence] == []
    at_start = page.evaluate(SENTENCES_WITH_WORK, [language, 0])
    assert all(first_byte in sentence for sentence in at_start.values()), at_start


SENTENCES_OF_A_RUN = """async ([language, extra]) => {
  const { describeFinding } = await import(`/scanner/messages-${language}.js`);
  const params = new Map(Object.entries({ table: 'wp_users', what: 'zip', offset: 0, trials: 1024, ...extra }));
  const rules = ['db.encoded_program', 'db.encoded_code', 'db.encoded_archive', 'db.encoded_compressed', 'db.compressed_not_checked'];
  return Object.fromEntries(rules.map((rule) => [rule, describeFinding({ rule, params })]));
}"""
RUN_WORDS = {
    "en": {
        "whole": "53 letters of standard base64 (A-Z, a-z, 0-9, + and /), 39 bytes once decoded.",
        "shortest": "32 letters of standard base64 (A-Z, a-z, 0-9, + and /), 24 bytes once decoded.",
        "longer": "The scanner judged its first 768 letters of standard base64 (A-Z, a-z, 0-9, + and /), 576 bytes once decoded, and the run goes on past them.",
        "users": "The row is in a table of user accounts",
        "unnamed": "The scanner could not tell which table the row is in",
    },
    "pl": {
        "whole": "i ma 53 znaki standardowego base64 (A-Z, a-z, 0-9, + i /), czyli 39 bajtów po zdekodowaniu.",
        "shortest": "i ma 32 znaki standardowego base64 (A-Z, a-z, 0-9, + i /), czyli 24 bajty po zdekodowaniu.",
        "longer": "Skaner sprawdził jego pierwsze 768 znaków standardowego base64 (A-Z, a-z, 0-9, + i /), czyli 576 bajtów po zdekodowaniu, a sam ciąg jest dłuższy.",
        "users": "Ten wiersz leży w tabeli kont użytkowników",
        "unnamed": "Skaner nie odczytał, z której tabeli jest ten wiersz",
    },
}
JUDGED_RULES = ["db.encoded_program", "db.encoded_code", "db.encoded_archive", "db.encoded_compressed"]


@pytest.mark.parametrize("language", ["en", "pl"])
def test_a_sentence_names_the_alphabet_and_the_decoded_bytes(language, page, site_url):
    """A spent budget judged no run, so it has no size to name."""
    page.goto(site_url)
    words = RUN_WORDS[language]
    whole = page.evaluate(SENTENCES_OF_A_RUN, [language, {"letters": 53, "decodedBytes": 39, "longer": 0}])
    shortest = page.evaluate(SENTENCES_OF_A_RUN, [language, {"letters": 32, "decodedBytes": 24, "longer": 0}])
    longer = page.evaluate(SENTENCES_OF_A_RUN, [language, {"letters": 768, "decodedBytes": 576, "longer": 1}])
    assert [
        rule for rule in JUDGED_RULES
        if words["whole"] not in whole[rule] or words["shortest"] not in shortest[rule] or words["longer"] not in longer[rule]
    ] == []
    assert "base64 (" not in whole["db.compressed_not_checked"]
    assert all(words["users"] not in sentence and words["unnamed"] not in sentence for sentence in whole.values())


@pytest.mark.parametrize("language", ["en", "pl"])
@pytest.mark.parametrize("reason", ["users", "unnamed"])
def test_every_sentence_of_a_withheld_row_says_why_it_quotes_nothing(reason, language, page, site_url):
    page.goto(site_url)
    sentences = page.evaluate(SENTENCES_OF_A_RUN, [language, {"withheld": reason}])
    assert [rule for rule, sentence in sentences.items() if RUN_WORDS[language][reason] not in sentence] == []


SHOWN_LINES = """async (language) => {
  const { LIST_TEXT } = await import(`/scanner/messages-${language}.js`);
  return [LIST_TEXT.decoded('x\\\\xda'), LIST_TEXT.unpacked('<?php eval('), LIST_TEXT.unpacked('ab'), LIST_TEXT.unpacked('')];
}"""
LINES = {
    "en": ["decoded: x\\xda", "unpacked: <?php eval(", "unpacked: ab", "the trial unpacked no bytes"],
    "pl": ["po zdekodowaniu: x\\xda", "po rozpakowaniu: <?php eval(", "po rozpakowaniu: ab", "próba nie rozpakowała ani bajtu"],
}


@pytest.mark.parametrize("language", ["en", "pl"])
def test_the_bytes_are_shown_on_lines_of_their_own(language, page, site_url):
    page.goto(site_url)
    assert page.evaluate(SHOWN_LINES, language) == LINES[language]


# A copy can hold any number of dumps: each one full of runs that cost a trial must not get a
# budget of its own. Plain rows of the same size are the yardstick.
MANY_DUMPS = 100
COSTLY_ZLIB_ROW = b"INSERT INTO `wp_options` VALUES (62,'bait','eJwE4IEAAAAAAID8XwMAMAAAAAAAAAAA','no');\n"
PLAIN_ZLIB_ROW = b"INSERT INTO `wp_options` VALUES (62,'bait','plain text of the same length here','no');\n"
ROWS_PER_DUMP = 1100
# Measured in Chromium: plain 0.34 s, the costly copy 0.49 s with one budget and 3.5 s with a
# budget for each dump.
MANY_DUMPS_SLOWDOWN_LIMIT = 3
MANY_DUMPS_SLACK_S = 0.5


def copy_of_many_dumps(row: bytes) -> bytes:
    return craft_zip([Member(f"dumps/part-{number:03d}.sql", row * ROWS_PER_DUMP) for number in range(MANY_DUMPS)])


def test_many_dumps_share_one_zlib_trial_budget(scan):
    timings = {}
    for label, row in (("plain", PLAIN_ZLIB_ROW), ("costly", COSTLY_ZLIB_ROW)):
        started = time.perf_counter()
        scan(copy_of_many_dumps(row), online=False)
        timings[label] = time.perf_counter() - started
    assert timings["costly"] < timings["plain"] * MANY_DUMPS_SLOWDOWN_LIMIT + MANY_DUMPS_SLACK_S, timings


def test_a_row_outside_an_insert_names_no_table(scan):
    """An UPDATE after an INSERT, and a name no WordPress table has: the table is left out rather
    than borrowed from the line before."""
    program = ROW_PROGRAM_TEXT
    dump = (
        b"INSERT INTO `wp_posts` VALUES (1,'hello');\n"
        b"UPDATE `wp_options` SET `option_value`='" + program + b"' WHERE `option_id`=40;\n"
        + DUMP_ENCODED_CODE.replace(b"`wp_postmeta`", b"`wp postmeta; safe`")
    )
    assert encoded_findings(scan, dump) == [
        ("db.encoded_code", {"table": "", "withheld": "unnamed"}),
        ("db.encoded_program", {"what": "windows_program", "table": "", "withheld": "unnamed"}),
    ]


def findings_of(report: dict, rule: str) -> list[dict]:
    return [entry for entry in report["findings"] if entry["rule"] == rule]


def unclaimed_findings(report: dict) -> list:
    return [entry["params"] for entry in findings_of(report, "db.unclaimed_encoded_option")]


MEASURE = {"letters": OPTION_RUN_LETTERS, "key": 8, "seconds": 60, "bytes": 8 * 1024 * 1024}


def unclaimed_finding(**changes: object) -> dict:
    """The params of one db.unclaimed_encoded_option finding: one option, searched to the end,
    with no name shown, unless `changes` says otherwise."""
    return {"options": 1, "unsearched": 0, "example": "", "search": "done", **MEASURE, **changes}


def test_an_unclaimed_option_is_named_with_the_measure_used(scan):
    found = unclaimed_findings(scan(SAMPLES_BY_NAME["database_unclaimed_option"].build()))
    assert found == [unclaimed_finding(example=UNCLAIMED_NAME.decode())]


UNCLAIMED_OPTIONS = "scanner/unclaimed-options.js"
ONE_CANDIDATE = {UNCLAIMED_OPTIONS: ("export const CANDIDATES_LIMIT = 1024;", "export const CANDIDATES_LIMIT = 1;")}
NO_SEARCH_TIME = {UNCLAIMED_OPTIONS: (
    "  const deadline = performance.now() + CLAIM_SEARCH_TIME_MS;", "  const deadline = performance.now() - 1;",
)}


def test_options_past_the_candidate_limit_count_as_unclaimed(scan_patched):
    """Keys past the limit are not looked up, so a claimed name first cannot hide the next one."""
    dump = option_row(CLAIMED_NAME, letters(LONG_OPTION_LETTERS)) + option_row(UNCLAIMED_NAME, letters(LONG_OPTION_LETTERS))
    found = unclaimed_findings(scan_patched(site_with_database(dump)(), ONE_CANDIDATE))
    assert found == [unclaimed_finding(unsearched=1)]


def test_a_copy_without_code_counts_every_option(scan_patched):
    """A backup of the database alone names every long option it holds, those past the limit too."""
    dump = option_row(CLAIMED_NAME, letters(LONG_OPTION_LETTERS)) + option_row(UNCLAIMED_NAME, letters(LONG_OPTION_LETTERS))
    report = scan_patched(craft_zip([Member("database.sql", dump)]), ONE_CANDIDATE)
    found = [entry["params"] for entry in findings_of(report, "db.options_not_compared")]
    assert found == [{"options": 2, "example": CLAIMED_NAME.decode(), "letters": OPTION_RUN_LETTERS}]


def test_the_name_limit_is_one_for_all_dumps_of_a_copy(scan_patched):
    """The first dump's name takes the copy's one place, so the second dump's row is counted unsearched."""
    archive = site_with_database(option_row(CLAIMED_NAME, letters(LONG_OPTION_LETTERS)), Member("old.sql", option_row(UNCLAIMED_NAME, letters(LONG_OPTION_LETTERS))))()
    found = [(entry["path"], entry["params"]) for entry in findings_of(scan_patched(archive, ONE_CANDIDATE), "db.unclaimed_encoded_option")]
    assert found == [("old.sql", unclaimed_finding(unsearched=1))]


def test_rows_sharing_a_key_are_each_counted(scan):
    dump = option_row(UNCLAIMED_NAME, letters(LONG_OPTION_LETTERS)) + option_row(UNCLAIMED_NAME + b"_more", letters(LONG_OPTION_LETTERS))
    assert [entry["options"] for entry in unclaimed_findings(scan(site_with_database(dump)()))] == [2]


def test_a_name_one_dump_took_costs_nothing_in_the_next(scan_patched):
    """Many backups of one database name the same options: they share the copy's one place."""
    archive = site_with_database(option_row(CLAIMED_NAME, letters(LONG_OPTION_LETTERS)), Member("old.sql", option_row(CLAIMED_NAME, letters(LONG_OPTION_LETTERS))))()
    assert unclaimed_findings(scan_patched(archive, ONE_CANDIDATE)) == []


def unclaimed_examples(report: dict) -> list:
    return [(entry["path"], entry["params"]["example"], entry["params"]["options"]) for entry in findings_of(report, "db.unclaimed_encoded_option")]


def test_each_dump_names_only_its_own_options(scan):
    archive = site_with_database(option_row(UNCLAIMED_NAME, letters(LONG_OPTION_LETTERS)), Member("old.sql", option_row(b"zq4wpm8t_other", letters(LONG_OPTION_LETTERS))))()
    assert unclaimed_examples(scan(archive)) == [("database.sql", UNCLAIMED_NAME.decode(), 1), ("old.sql", "zq4wpm8t_other", 1)]


def test_a_dump_names_its_own_option_of_a_start_another_dump_took(scan):
    """Two dumps whose names share their start: each finding names its own dump's option."""
    archive = site_with_database(option_row(b"xq7vlk2m_alpha", letters(LONG_OPTION_LETTERS)), Member("old.sql", option_row(b"xq7vlk2m_bravo", letters(LONG_OPTION_LETTERS))))()
    assert unclaimed_examples(scan(archive)) == [("database.sql", "xq7vlk2m_alpha", 1), ("old.sql", "xq7vlk2m_bravo", 1)]


OPTION_NAMES = "scanner/option-names.js"
ONE_OWN_NAME = {OPTION_NAMES: ("export const OWN_NAMES_LIMIT = 1024;", "export const OWN_NAMES_LIMIT = 1;")}


def test_dumps_share_one_room_for_names_of_their_own(scan_patched):
    """Dumps whose names differ from the first dump's: the copy has room for one name of their own,
    so the third dump's finding counts its option and names none, and the fourth names the option
    whose name it may show."""
    archive = site_with_database(
        option_row(b"xq7vlk2m_alpha", letters(LONG_OPTION_LETTERS)),
        Member("old.sql", option_row(b"xq7vlk2m_bravo", letters(LONG_OPTION_LETTERS))),
        Member("older.sql", option_row(b"xq7vlk2m_charlie", letters(LONG_OPTION_LETTERS))),
        Member("oldest.sql", option_row(b"xq7vlk2m_delta", letters(LONG_OPTION_LETTERS)) + option_row(b"zq4wpm8t_other", letters(LONG_OPTION_LETTERS))),
    )()
    assert unclaimed_examples(scan_patched(archive, ONE_OWN_NAME)) == [
        ("database.sql", "xq7vlk2m_alpha", 1), ("old.sql", "xq7vlk2m_bravo", 1), ("older.sql", "", 1),
        ("oldest.sql", "zq4wpm8t_other", 2),
    ]


def test_a_copy_without_code_past_the_own_names_names_no_option(scan_patched):
    archive = craft_zip([
        Member("database.sql", option_row(b"xq7vlk2m_alpha", letters(LONG_OPTION_LETTERS))),
        Member("old.sql", option_row(b"xq7vlk2m_bravo", letters(LONG_OPTION_LETTERS))),
        Member("older.sql", option_row(b"xq7vlk2m_charlie", letters(LONG_OPTION_LETTERS))),
    ])
    found = [(entry["path"], entry["params"]["example"]) for entry in findings_of(scan_patched(archive, ONE_OWN_NAME), "db.options_not_compared")]
    assert found == [("database.sql", "xq7vlk2m_alpha"), ("old.sql", "xq7vlk2m_bravo"), ("older.sql", "")]


# Dumps that each hold the book's 1,024 keys under names of their own: the names all dumps keep
# together stop at the copy's limit, however many dumps there are.
OWN_NAMES_OF_MANY_DUMPS = """async (dumps) => {
  const { createKeyBook, createDumpTally, OWN_NAMES_LIMIT } = await import('/scanner/option-names.js');
  const book = createKeyBook();
  let ownNames = 0;
  let nameless = 0;
  for (let dump = 0; dump < dumps; dump += 1) {
    const tally = createDumpTally(book);
    for (let key = 0; key < 1024; key += 1) {
      const name = `${String(key).padStart(8, '0')}_${dump}`;
      tally.count(book.intern(name), name);
    }
    const held = tally.held();
    ownNames += held.examples?.size ?? 0;
    nameless += Array.from(held.pairs).filter((word, position) => position % 2 === 0 && word >= 2 ** 31).length;
  }
  return { ownNames, nameless, limit: OWN_NAMES_LIMIT };
}"""


def test_the_names_dumps_keep_of_their_own_are_bounded_for_the_copy(page, site_url):
    page.goto(site_url)
    kept = page.evaluate(OWN_NAMES_OF_MANY_DUMPS, 4)
    assert kept == {"ownNames": 1024, "nameless": 2 * 1024, "limit": 1024}


KEPT_OF_A_DUMP = """async (row) => {
  const { createDumpReader } = await import('/scanner/database.js');
  const reader = createDumpReader();
  reader.feed(new TextEncoder().encode(row));
  reader.finish();
  const held = reader.found.optionHeld;
  const arrayBytes = Object.values(held).filter(ArrayBuffer.isView).reduce((total, array) => total + array.byteLength, 0);
  return { pairs: Array.from(held.pairs), examples: held.examples, arrayBytes };
}"""


def test_a_dump_keeps_only_the_keys_it_holds(page, site_url):
    """What a dump keeps to the end of the scan grows with its own rows, not with the book's size:
    one key is its index in the book and its rows, and no name of its own when the book has it."""
    page.goto(site_url)
    kept = page.evaluate(KEPT_OF_A_DUMP, option_row(UNCLAIMED_NAME, letters(LONG_OPTION_LETTERS)).decode())
    assert kept == {"pairs": [0, 1], "examples": None, "arrayBytes": 8}


def test_a_copy_without_code_shows_the_name_as_written(scan):
    name = "zażółć_ustawienia"
    report = scan(craft_zip([Member("database.sql", option_row(name.encode(), letters(LONG_OPTION_LETTERS)))]))
    assert [entry["params"]["example"] for entry in findings_of(report, "db.options_not_compared")] == [name]


def test_rows_sharing_a_key_take_one_place_under_the_limit(scan_patched):
    """Two claimed rows with one key take one place, so the unclaimed row after them is the only one
    past the limit, and the claimed ones are not counted as unclaimed."""
    dump = (
        option_row(CLAIMED_NAME, letters(LONG_OPTION_LETTERS)) + option_row(CLAIMED_NAME + b"_2", letters(LONG_OPTION_LETTERS))
        + option_row(UNCLAIMED_NAME, letters(LONG_OPTION_LETTERS))
    )
    found = unclaimed_findings(scan_patched(site_with_database(dump)(), ONE_CANDIDATE))
    assert found == [unclaimed_finding(unsearched=1)]


def test_a_name_outside_ascii_is_shown_as_written(scan):
    """The dump is read one character per byte; the name the finding shows is UTF-8 again."""
    name = "zażółć_ustawienia"
    found = unclaimed_findings(scan(site_with_database(option_row(name.encode(), letters(LONG_OPTION_LETTERS)))()))
    assert [entry["example"] for entry in found] == [name]


def test_a_search_out_of_time_says_so(scan_patched):
    """Past its time the search stops, and the finding says the names were not looked for to the end."""
    found = unclaimed_findings(scan_patched(SAMPLES_BY_NAME["database_claimed_option"].build(), NO_SEARCH_TIME))
    assert found == [unclaimed_finding(example=CLAIMED_NAME.decode(), search="time")]


PIECE_SEARCH = """async ([text, key, cuts]) => {
  const { createPieceSearch } = await import('/scanner/unclaimed-options.js');
  const bytes = new TextEncoder().encode(text);
  return cuts.map((cut) => {
    const search = createPieceSearch([key, 'zzzzzzzz']);
    search.startFile();
    search.feed(bytes.subarray(0, cut));
    search.feed(bytes.subarray(cut));
    search.startFile();
    search.feed(new TextEncoder().encode('zzzz'));
    search.feed(new TextEncoder().encode('zzzz'));
    return [search.found(key), search.found('zzzzzzzz')];
  });
}"""


def test_a_name_cut_between_two_pieces_of_a_file_is_found(page, site_url):
    """Found wherever the pieces of one file part; never across two files."""
    page.goto(site_url)
    text = "x" * 20 + "wp_versi" + "x" * 20
    found_per_cut = page.evaluate(PIECE_SEARCH, [text, "wp_versi", list(range(15, 35))])
    assert found_per_cut == [[True, True]] * 20


def test_a_key_is_not_carried_from_one_file_into_the_next(page, site_url):
    page.goto(site_url)
    across = """async () => {
      const { createPieceSearch } = await import('/scanner/unclaimed-options.js');
      const search = createPieceSearch(['wp_versi']);
      search.startFile();
      search.feed(new TextEncoder().encode('xxxxwp_v'));
      search.startFile();
      search.feed(new TextEncoder().encode('ersixxxx'));
      return search.found('wp_versi');
    }"""
    assert page.evaluate(across) is False


def test_the_hosts_taken_as_the_site_are_shown(scan, page):
    """The dump decides which hosts are the site's own, and anything in a dump can be written by
    the copy's author, so the visitor sees which ones were taken."""
    report = scan(SAMPLES_BY_NAME["database_scripts"].build())
    assert report["siteHosts"] == ["example.org"]
    page.wait_for_function("""() => document.querySelector('[data-scanner="log"]').textContent.includes(
      "the database names the site's own address: example.org.")""")


def test_dump_baits_cost_about_what_their_size_costs(page, site_url):
    """Text built against the reader must not hold the scan."""
    page.goto(site_url)
    slow_baits = [*SLOW_BAITS, ZLIB_BAIT, *ZLIB_COSTLY_BAITS]
    timed = page.evaluate(TIME_THE_READER, {"rows": [PLAIN_ROW, *DUMP_BAITS, *slow_baits, *LINE_BAITS], "bytes": BAIT_BYTES})
    multiples = (
        {bait: BAIT_SLOWDOWN_LIMIT for bait in DUMP_BAITS}
        | {bait: SLOW_BAIT_SLOWDOWN_LIMIT for bait in slow_baits}
        | {bait: LINE_BAIT_SLOWDOWN_LIMIT for bait in LINE_BAITS}
    )
    slow = {bait: round(timed[bait]) for bait, multiple in multiples.items() if timed[bait] > timed[PLAIN_ROW] * multiple + BAIT_SLACK_MS}
    assert slow == {}, f"plain rows {timed[PLAIN_ROW]:.0f} ms"


# Rows of an options table are read character by character (option-rows.js), the rest of a
# dump is skipped by indexOf: short rows, rows whose values are long runs, and one line of 8 MB.
OPTION_BAITS = [
    "INSERT INTO `wp_options` VALUES (1,'blogname','A site','yes');\n",
    "INSERT INTO `wp_options` VALUES (1,'n','" + "Q" * 2000 + "','no');\n",
    "INSERT INTO `wp_options` VALUES (1,'n','" + "Q" * 200 + "\\\\\\'','no'),",
    # An open statement, then lines of rows; and then nothing but empty lines, each one decided.
    "INSERT INTO `wp_options` VALUES\n" + "(1,'n','QQQQ','no'),\n" * 200,
    "INSERT INTO `wp_options` VALUES\n" + "\n" * 400,
    # Lines of one bracket inside an open statement, each a row begun; a value as a hex literal; a
    # CREATE TABLE that never ends, whose columns stop being kept past MySQL's limit.
    "INSERT INTO `wp_options` VALUES\n" + "(\n" * 400,
    "INSERT INTO `wp_options` VALUES\n" + " (\n" * 400,
    "INSERT INTO `wp_options` VALUES\n" + " \n" * 400,
    "INSERT INTO `wp_options` VALUES (1,'n',0x" + "51" * 1000 + ",'no');\n",
    "CREATE TABLE `wp_options` (\n" + " `` \n" * 5000,
]
OPTION_BAIT_SLOWDOWN_LIMIT = 6


def test_options_rows_cost_about_what_their_size_costs(page, site_url):
    page.goto(site_url)
    timed = page.evaluate(TIME_THE_READER, {"rows": [PLAIN_ROW, *OPTION_BAITS], "bytes": BAIT_BYTES})
    slow = {bait[:60]: round(timed[bait]) for bait in OPTION_BAITS if timed[bait] > timed[PLAIN_ROW] * OPTION_BAIT_SLOWDOWN_LIMIT + BAIT_SLACK_MS}
    assert slow == {}, f"plain rows {timed[PLAIN_ROW]:.0f} ms; {timed}"


def test_slow_dump_baits_grow_with_their_size(page, site_url):
    """The two shapes the reader spends most on (measured 2026-11-21 in Node: 32-letter runs that
    start like a program about 5 times plain rows, nine backslashes before n about 4.6 times) are
    held to growing with their size: 4 times the bytes may take at most GROWTH_LIMIT times as long.
    A cost that grows faster than the dump shows here whatever the machine's speed."""
    page.goto(site_url)
    growth = page.evaluate(TIME_GROWTH, {"rows": [*SLOW_BAITS, *LINE_BAITS], "bytes": GROWTH_SMALL_BYTES, "factor": GROWTH_FACTOR, "limit": GROWTH_LIMIT})
    too_fast_growing = {bait: round(ratio, 1) for bait, ratio in growth.items() if ratio > GROWTH_LIMIT}
    assert too_fast_growing == {}, growth


def test_a_dump_cut_anywhere_reads_the_same(page, site_url):
    page.goto(site_url)
    start = len(FILLER) - CUT_MARGIN
    cuts = list(range(start, len(FILLER) + len(PATTERNS) + CUT_MARGIN, CUT_STEP))
    summaries = page.evaluate(READ_IN_PIECES, {"dump": DUMP, "cuts": cuts, "pieceBytes": 97})
    assert len(ACTIVE_LIST) > 1024
    assert all(read == EXPECTED for read in summaries), next(
        (cut, read) for cut, read in zip([*cuts, "pieces of 97 bytes"], summaries, strict=True) if read != EXPECTED
    )


# Option rows whose reading spans lines or depends on where the table's name stands: a name too far
# into its line to count, VALUES on the next line, a value as a hex literal after a blank, and a
# row behind a head's worth of blanks in an open statement.
OPTION_SHAPES = (
    b"INSERT INTO" + b" " * 300 + b"`wp_options` VALUES (70,'far_name','" + letters(LONG_OPTION_LETTERS) + b"','no');\n"
    + OPTION_COLUMNS_INSERT + b"\nVALUES\n\t(71,'sequel_name','" + letters(LONG_OPTION_LETTERS) + b"','no');\n"
    + b"INSERT INTO `wp_options` VALUES (72, 'hex_name', 0x" + letters(LONG_OPTION_LETTERS).hex().encode() + b", 'no');\n"
    + b"INSERT INTO `wp_options` VALUES\n" + b" " * BLANKS_PAST_THE_HEAD + b"x\n(73,'blank_name','" + letters(LONG_OPTION_LETTERS) + b"','no');\n"
    + b"INSERT INTO `wp_options` VALUES\n" + b" " * 40 + b"\n(74,'space_name','" + letters(LONG_OPTION_LETTERS) + b"','no');\n"
    + b"INSERT INTO `wp_options` VALUES\n" + b" " * BLANKS_PAST_THE_HEAD + b"\n(75,'longblank_name','" + letters(LONG_OPTION_LETTERS) + b"','no');\n"
    + b"INSERT INTO `wp_options` VALUES\n" + b" " * BLANKS_PAST_THE_HEAD + b"\r     \n(76,'crblank_name','" + letters(LONG_OPTION_LETTERS) + b"','no');\n"
    + b"INSERT INTO `wp_options` VALUES\n" + b" " * BLANKS_PAST_THE_HEAD + b"\r\n(77,'crlfblank_name','" + letters(LONG_OPTION_LETTERS) + b"','no');\n"
).decode()
OPTION_SHAPES_READ = {
    "candidates": [
        {"key": "sequel_n", "example": "sequel_name", "rows": 1},
        {"key": "hex_name", "example": "hex_name", "rows": 1},
        {"key": "space_na", "example": "space_name", "rows": 1},
        {"key": "longblan", "example": "longblank_name", "rows": 1},
        {"key": "crlfblan", "example": "crlfblank_name", "rows": 1},
    ],
    "beyond": 0,
}
OPTION_SHAPES_CUT_STEP = 41


def test_option_rows_read_the_same_cut_anywhere(page, site_url):
    """Cut at a step through the shapes and right after each carriage return, where a line of
    blanks is decided across two pieces."""
    page.goto(site_url)
    after_returns = [position + 1 for position, character in enumerate(OPTION_SHAPES) if character == "\r"]
    cuts = sorted({*range(1, len(OPTION_SHAPES), OPTION_SHAPES_CUT_STEP), *after_returns})
    summaries = page.evaluate(READ_IN_PIECES, {"dump": OPTION_SHAPES, "cuts": cuts, "pieceBytes": 7})
    wrong = [(cut, read["encodedOptions"]) for cut, read in zip([*cuts, "pieces of 7 bytes"], summaries, strict=True) if read["encodedOptions"] != OPTION_SHAPES_READ]
    assert wrong == []


def test_a_packed_dump_is_unpacked_only_to_the_limit(scan_patched):
    """Past the limit the rest is not read, and that is said: the eval behind 640 KB of rows is not seen."""
    archive = site_with_database(gzip_members(DUMP_ROWS, DUMP_EVAL), name="database.sql.gz")()
    found = scan_patched(archive, SMALL_UNPACK_LIMIT)["findings"]
    assert [(entry["rule"], entry["path"], entry["params"]) for entry in found] == [
        ("db.unpacked_too_large", "database.sql.gz", {"bytes": 1024}),
    ]
