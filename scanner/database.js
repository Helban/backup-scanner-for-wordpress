// SPDX-License-Identifier: GPL-3.0-or-later
//
// The database dump read as a stream: a dump of a gigabyte never sits in memory whole. What
// this module looks for is what this scanner's private prototype looked for in the dump:
//   eval of base64_decode stored anywhere, the classic hidden PHP in options or posts;
//   a file kept in a row as base64 text (a program, PHP code, an archive), told by its first
//     bytes once decoded, the way php-rules.js judges such a string in a PHP file, and zlib data
//     (PHP's gzcompress), told by its header and a trial unpacking of what follows;
//   PHP kept by snippet plugins (WPCode rows, a Code Snippets table), which a clean file tree
//     says nothing about;
//   plugins the dump calls active whose folder the copy lacks (a partial export);
//   options holding a long base64 value whose name no file of the copy mentions
//     (unclaimed-options.js);
//   <script src> pointing at outside hosts;
//   sentences written for an AI assistant reading the copy.
// It also reads the site's own address (siteurl, home), which the settings check needs to tell the
// site's redirects from redirects elsewhere. Worker side only.
//
// The text is searched with indexOf and, for base64, with one loop over its characters that
// skips ahead, and the few regular expressions only ever see a slice of at most LOOKAHEAD
// characters, so the cost grows with the size of the dump and nothing else.
// A dump packed with gzip is unpacked on the way (gunzip.js), whatever its name says.

import { ENCODED_MIN_LENGTH } from './code-rules.js';
import { withoutWww } from './config-rules.js';
import { DAMAGED, PROGRESS_INTERVAL_MS, streamWholeFile } from './entries.js';
import { createGunzip, unpackZlibHead } from './gunzip.js';
import { bytesOf, decodeBase64, packedFileIn } from './php-rules.js';
import { holdsPhpOpenTag } from './signatures.js';
import { LONGEST_INSTRUCTION, findInstruction } from './text-rules.js';
import { COMMENT_LINE, OPTION_RUN_LETTERS, ROW_START, VALUES_LINE, createOptionRowReader } from './option-rows.js';
import { IDENTIFIER } from './option-tables.js';
import { candidatesOf, createKeyBook } from './option-names.js';
import { CLAIM_FILE_LIMIT_BYTES, CLAIM_SEARCH_TIME_MS, NAME_KEY_LENGTH, findUnclaimedKeys, holdsCode } from './unclaimed-options.js';
import { CUT_MARK, asUtf8, excerptLeadingTo } from './excerpt.js';
import {
  REPLAY, TRY, createTrialBudget, meetCandidate, noteNamed, noteUntried, planTrial, resumeFailed, trialOutcome,
} from './trial-resume.js';

// Every match is judged with this many characters after it and LOOKBEHIND before it. The tail
// of one piece is carried into the next, so a match cut in two by the stream is still seen,
// and seen once.
const LOOKAHEAD = 1024;
const LOOKBEHIND = 64;
const ACTIVE_PLUGINS_LIMIT = 64 * 1024;
const HOSTS_LISTED = 5;
// WPCode keeps snippets as posts of this type; Code Snippets in its own table (checked in
// both plugins' sources on 2026-11-09). Both run the PHP they store.
const SNIPPET_PLUGINS = new Set(['insert-headers-and-footers', 'code-snippets']);
const SNIPPET_POST_TYPE = '\'wpcode\'';
const TABLE_START = 'create table `';
const SNIPPET_TABLE_END = 'snippets';
// A backtick further than this from `create table` closes something else than a table name.
const TABLE_NAME_REACH = 128;
const EVAL_BEFORE_DECODE = /eval\s*\(\s*(?:gzinflate\s*\(\s*)?$/;
// Run on one tag only (tagEnd), never on the text around it.
const SCRIPT_SOURCE = /\ssrc=\\?["']?https?:\/\/([^/\\'"\s>]{1,253})/;
const SITE_ADDRESS = /^'(?:siteurl|home)'\s*,\s*'https?:\/\/([^/'\\:]{1,253})/;
const ACTIVE_LIST_KEYS = ['\'active_plugins\'', '\'active_sitewide_plugins\''];
// 'active_plugins', 'a:2:{...}': the value opens a few characters after the key.
const KEY_TO_VALUE = 64;
// A serialized plugin path: s:19:"akismet/akismet.php" (mysqldump writes the quotes as \").
const PLUGIN_PATH = /s:\d+:\\?"([^"/\\]+)\//g;

// Base64 kept in a row. A run is base64 letters, and inside it escaped line breaks (mysqldump
// writes \n, JSON inside a row \\n; chunk_split puts one every 76 letters) and escaped slashes
// (JSON writes \/, which mysqldump makes \\/). PHP's base64_decode skips the breaks, so they
// are skipped here too. Only the head of a run is decoded: 768 letters are 576 bytes, which
// reach the PE header of a Windows program at its usual place (byte 128 to 280) and the
// "ustar" of a tar at byte 257. A run is also judged from behind its first group of line
// breaks: a mail keeps its attachment behind a header line that ends in letters
// ("filename=setup.exe\r\n\r\nTVqQ"), and read as one run the two decode out of step.
const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const IS_BASE64_LETTER = new Uint8Array(256);
for (const letter of BASE64_ALPHABET) IS_BASE64_LETTER[letter.charCodeAt(0)] = 1;
const BACKSLASH = 0x5c;
const SLASH = 0x2f;
// The n and r of an escaped line break.
const isBreakLetter = (code) => code === 0x6e || code === 0x72;
// Escaping inside escaping doubles the backslashes each time: four levels are 8.
const ESCAPE_BACKSLASHES_MAX = 8;
const HEAD_LETTERS = 768;
// Whether a run goes on past its head is told by looking past at most this many escaped line
// breaks (\r\n is two) for a letter.
const BREAKS_LOOKED_PAST = 2;
// A run, and the second head judged behind its first line breaks, are read no further than this
// from the run's start, so whatever the piece it starts in, both are read the same. An escape is
// up to ESCAPE_BACKSLASHES_MAX + 1 characters: the last one read may end that far past the reach,
// and the look past the head reads up to BREAKS_LOOKED_PAST + 1 escapes more.
const ESCAPE_REACH = ESCAPE_BACKSLASHES_MAX + 1;
const RUN_REACH = LOOKAHEAD - (BREAKS_LOOKED_PAST + 2) * ESCAPE_REACH;
// What a base64 letter is, told by the backslashes right in front of it.
const DATA_LETTER = 0;
// The n, r or / of an escaped line break or slash: part of a run, which starts at the escape's
// backslash and never at this letter.
const ESCAPE_LETTER = 1;
// The 0 of \0, the Z of \Z, the t of \t: mysqldump's escapes of characters that are no base64
// letters at all. They belong to their backslash, so a run starts behind them.
const ESCAPED_CHARACTER = 2;
// The statement at the start of a line, read this far (a database name, the IGNORE and
// LOW_PRIORITY words and a 64-character table name in backticks fit).
const STATEMENT_HEAD = 256;
// INSERT or REPLACE, its optional words, then the table with or without its database in front, each
// name in backticks, in double quotes (ANSI_QUOTES) or bare. The name must end where a name ends
// (white space, its column list, the line's end): a name read only up to a character the pattern
// does not take would be another table's.
const INSERT_STATEMENT = new RegExp(
  '^[ \\t]*(?:insert|replace)[ \\t]+(?:(?:low_priority|delayed|high_priority|ignore)[ \\t]+)*(?:into[ \\t]+)?'
  + `(?:${IDENTIFIER}[ \\t]*\\.[ \\t]*)?(${IDENTIFIER})(?=[ \\t(]|\\r?$)`,
  'i',
);
const TABLE_NAME = /^[A-Za-z0-9_$]{1,64}$/;
const NAME_QUOTES = /[`"]/g;
// Words of the statement's grammar, read as the name only when the real name is in a form the
// pattern does not take.
const STATEMENT_WORDS = new Set(['into', 'ignore', 'low_priority', 'delayed', 'high_priority', 'values', 'value', 'set', 'select']);
const LINE_FEED = 0x0a;
const CARRIAGE_RETURN = 0x0d;
const HASH = 0x23;
const OPEN_PARENTHESIS = 0x28;
const HYPHEN = 0x2d;
const SEMICOLON = 0x3b;
const HEAD_CUT = '\0';
// The breaks of a run taken out before decoding; the backslashes of \/ go with the other
// characters base64_decode skips.
const ESCAPED_BREAK = /\\+[nr]/g;
// A zlib stream, what PHP's gzcompress writes (RFC 1950): deflate with a 32 KB window, then the
// second byte zlib writes for its four groups of compression levels. Only in rows: in a PHP file
// the same mark would turn a random string in always-loaded code red, and the PHP checks read
// gzuncompress of base64_decode as a shape there. Two bytes are weak: random base64 has them
// once in 16,384 runs, and a WordPress 6.8 password hash is such a run, one per account. So the
// start of what follows is also unpacked, and a stream that ends there must end in its right
// checksum, as PHP's gzuncompress asks; random bytes break deflate within a few bytes. Only
// TRIAL_INPUT_BYTES of it: a dump built of runs whose every head unpacks far (dynamic blocks with
// wide tables, matches that grow the output) cost up to 550 times plain rows when the whole
// 576-byte head was unpacked, and stalled the scan in WebKit.
const ZLIB_RULE = 'db.encoded_compressed';
const ZLIB_UNCHECKED_RULE = 'db.compressed_not_checked';
// A resumed pass that did not read the file the way the pass before did (trial-resume.js).
const RESUME_FAILED_RULE = 'db.trials_not_resumed';
// An honest copy has a candidate once in some 16,384 base64 runs, so this many is a copy built
// against the trial. It is one budget for the whole copy, not one per dump: a copy can hold any
// number of dumps. Spent on the costliest candidate measured (32 letters of 15-bit code tables
// and a broken block), 4,096 trials took about 0.25 s in Node and more in WebKit, where 8 MB of
// that candidate read 15.6 times slower than plain rows; hence a quarter of that.
const ZLIB_TRIAL_BUDGET = 1024;
const ZLIB_WINDOW_BYTE = 0x78;
const ZLIB_LEVEL_BYTES = new Set([0x01, 0x5e, 0x9c, 0xda]);
const ZLIB_HEADER_BYTES = 2;
// Deflate read in a trial, and the checksum of a stream that ends inside them.
const TRIAL_INPUT_BYTES = 64;
const ADLER_BYTES = 4;
// A finding about a file kept as base64 shows its work, so that a reader can find the row and
// check it: where the letters it judged start in the dump, the row up to them, the first bytes
// they decode to and, for zlib, the first bytes the trial unpacked, with "…" when there are more.
// Bytes are shown as printable ASCII, any other byte as \xNN, and so are the backslash and the
// double quote, so the text reads one way and cannot close the sentence's quote.
const SHOWN_BYTES = 32;
// Tables of user accounts hold password hashes, reset keys and session tokens, whatever format a
// hasher filter picks, so a finding there names its table and place but never quotes the row or
// its bytes, on the page or in a report. Told by the table, since rows are not split into columns;
// any prefix, with or without "_". A row whose table cannot be read could be one of them.
const USER_TABLE = /(?:users|usermeta)$/i;
const WITHHELD_USERS = 'users';
const WITHHELD_UNNAMED = 'unnamed';
const ROW_QUOTES = ['excerpt', 'decoded', 'unpacked'];
const PRINTABLE_FIRST = 0x20;
const PRINTABLE_END = 0x7f;
const ESCAPED_PRINTABLE = new Set([0x5c, 0x22]);

// mysqldump's .sql, the same packed with gzip, and the database file of UpdraftPlus,
// backup_<date>-<site>-db.gz (-db1.gz and on for further databases; its backup.php).
const DUMP_NAME = /(?:\.sql|\.sql\.gz|-db\d*\.gz)$/i;
export const isDatabaseDump = (name) => DUMP_NAME.test(name);

// A packed dump is unpacked no further than this; the rest is named as not checked. A zero bomb
// of 4 MB reaches it, an honest dump of a site someone runs at home rarely does.
const UNPACKED_LIMIT_BYTES = 4 * 1024 ** 3;
const GZIP_START = [0x1f, 0x8b];

// Reads every dump in `dumps` and reports what it finds. Returns the site's host names and where
// the zlib trials stopped (trial-resume.js); `container.trialResume` is where an earlier pass over
// the same file stopped them, or null. The options whose names the copy's files are searched for
// are reported once every dump is read, so the copy's files are read at most once, and not at all
// when no dump has such an option.
export const checkDatabases = async (container, dumps, presentPlugins) => {
  const siteHosts = new Set();
  const zlibTrials = createTrialBudget(container.trialResume ?? null);
  const optionKeys = createKeyBook();
  const encodedOptions = [];
  for (const [index, entry] of dumps.entries()) {
    zlibTrials.dump = index;
    const reading = createDumpReader(zlibTrials, optionKeys);
    const input = createDumpInput(reading, container.alive);
    const reportProgress = createProgress(entry, container.progress);
    const failure = await streamWholeFile(container, entry, (piece) => {
      input.push(piece);
      reportProgress(piece.length);
    });
    const unpacking = input.finish();
    reading.finish();
    container.progress({ stage: 'database', done: entry.uncompressedSize, total: entry.uncompressedSize, path: '' });
    // Data that cannot be reached at all was reported by the first-bytes check already.
    if (failure === DAMAGED || unpacking === 'damaged' || unpacking === 'truncated') {
      container.reporter.report('entry.corrupt_data', entry.name, { reason: 'database' });
    }
    if (unpacking === 'too_large') container.reporter.report('db.unpacked_too_large', entry.name, { bytes: UNPACKED_LIMIT_BYTES });
    reportDump(container.reporter, { path: entry.name, found: reading.found }, presentPlugins);
    for (const host of reading.found.siteHosts) siteHosts.add(host);
    encodedOptions.push({ path: entry.name, held: reading.found.optionHeld, beyond: reading.found.optionBeyond });
  }
  if (resumeFailed(zlibTrials)) {
    const { dump, offset } = zlibTrials.resumeAt;
    container.reporter.report(RESUME_FAILED_RULE, dumps[dump]?.name ?? '', { offset });
  }
  await reportUnclaimedOptions(container, encodedOptions, optionKeys);
  return { siteHosts, trials: trialOutcome(zlibTrials) };
};

// `encodedOptions` holds, per dump, the keys of `book` it holds with their rows (option-names.js)
// and the rows past the copy's limit. Rows past the limit mean that the copy's dumps hold the limit's worth of keys.
const reportUnclaimedOptions = async (container, encodedOptions, book) => {
  const keys = Array.from({ length: book.size }, (_, index) => book.entry(index).key);
  if (keys.length === 0) return;
  // A copy with no code, a backup of the database alone, cannot tell whose an option is.
  if (!holdsCode(container.archive.entries)) {
    reportOptionsNotCompared(container.reporter, encodedOptions, book);
    return;
  }
  const { unclaimed, isComplete } = await findUnclaimedKeys(container, keys);
  const unclaimedKeys = new Set(unclaimed);
  for (const { path, held, beyond } of encodedOptions) {
    const unclaimedHere = candidatesOf(book, held).filter((candidate) => unclaimedKeys.has(candidate.key));
    const options = unclaimedHere.reduce((total, candidate) => total + candidate.rows, beyond);
    if (options === 0) continue;
    container.reporter.report('db.unclaimed_encoded_option', path, {
      options,
      unsearched: beyond,
      example: firstNameOf(unclaimedHere),
      letters: OPTION_RUN_LETTERS,
      key: NAME_KEY_LENGTH,
      bytes: CLAIM_FILE_LIMIT_BYTES,
      search: isComplete ? 'done' : 'time',
      seconds: CLAIM_SEARCH_TIME_MS / 1000,
    });
  }
};

const reportOptionsNotCompared = (reporter, encodedOptions, book) => {
  for (const { path, held, beyond } of encodedOptions) {
    const candidates = candidatesOf(book, held);
    const options = candidates.reduce((total, candidate) => total + candidate.rows, beyond);
    if (options === 0) continue;
    reporter.report('db.options_not_compared', path, {
      options,
      example: firstNameOf(candidates),
      letters: OPTION_RUN_LETTERS,
    });
  }
};

// The first name the dump may show among its candidates; a key past the copy's room for names of
// its own has none, and a finding whose keys all lack one names no option.
const firstNameOf = (candidates) => {
  const named = candidates.find((candidate) => candidate.example !== null);
  return named === undefined ? '' : asUtf8(named.example);
};

// The first two bytes decide whether the dump is unpacked, not its name, which can be wrong
// either way. finish() returns the state of the unpacking ('ended' for a dump that was not
// packed).
const createDumpInput = (reading, alive) => {
  let start = new Uint8Array(0);
  let gunzip = null;
  let isDecided = false;
  const feed = (piece) => (gunzip === null ? reading.feed(piece) : gunzip.push(piece));
  return {
    push(piece) {
      if (isDecided) {
        feed(piece);
        return;
      }
      const joined = new Uint8Array(start.length + piece.length);
      joined.set(start);
      joined.set(piece, start.length);
      start = joined;
      if (start.length < GZIP_START.length) return;
      isDecided = true;
      if (GZIP_START.every((byte, index) => start[index] === byte)) {
        gunzip = createGunzip({
          onBytes: (bytes) => {
            reading.feed(bytes);
            alive();
          },
          limitBytes: UNPACKED_LIMIT_BYTES,
        });
      }
      feed(start);
    },
    finish() {
      if (!isDecided) reading.feed(start);
      return gunzip === null ? 'ended' : gunzip.finish().state;
    },
  };
};

// Progress counts the bytes of the file as stored, which for a packed dump is not what the
// reader sees.
const createProgress = (entry, progress) => {
  let bytes = 0;
  let lastProgress = -Infinity;
  return (pieceBytes) => {
    bytes += pieceBytes;
    const now = performance.now();
    if (now - lastProgress <= PROGRESS_INTERVAL_MS) return;
    lastProgress = now;
    progress({ stage: 'database', done: bytes, total: entry.uncompressedSize, path: entry.name });
  };
};

const reportDump = (reporter, { path, found }, presentPlugins) => {
  if (found.evalOfDecoded) reporter.report('db.eval_base64', path, {});
  for (const [rule, params] of found.encodedFiles) reporter.report(rule, path, params);
  if (found.snippetRows) reporter.report('db.snippet_rows', path, {});
  const activeSnippets = [...found.activePlugins].filter((slug) => SNIPPET_PLUGINS.has(slug));
  if (activeSnippets.length > 0) reporter.report('db.snippet_plugin_active', path, { plugins: activeSnippets.join(', ') });
  const missing = [...found.activePlugins].filter((slug) => !presentPlugins.has(slug)).sort();
  if (missing.length > 0) reporter.report('db.active_plugin_missing', path, { missing: missing.length, example: missing.slice(0, HOSTS_LISTED).join(', ') });
  // The site's own address may stand later in the dump than the posts that load its scripts.
  const hosts = [...found.scriptHosts].filter((host) => !found.siteHosts.has(withoutWww(host))).sort();
  if (hosts.length > 0) {
    reporter.report('db.external_script_host', path, { hosts: hosts.length, example: hosts.slice(0, HOSTS_LISTED).join(', ') });
  }
  if (found.instruction !== null) reporter.report('text.ai_instruction', path, { what: found.instruction });
};

// Takes the dump piece by piece (feed), then finish(); `found` holds the result. Exported for
// the test that cuts one dump at every offset. A piece is read at once and never kept.
// `zlibTrials` is the copy's budget of trial unpackings and `optionKeys` its book of option
// names, each shared by all its dumps.
export const createDumpReader = (zlibTrials = createTrialBudget(), optionKeys = createKeyBook()) => {
  const decoder = new TextDecoder('latin1');
  const found = {
    evalOfDecoded: false,
    // Rule -> { what, table } of the first file of that kind found as base64 text.
    encodedFiles: new Map(),
    zlibTrials,
    snippetRows: false,
    activePlugins: new Set(),
    scriptHosts: new Set(),
    siteHosts: new Set(),
    instruction: null,
    // Options rows whose value holds a long base64 run, set by finish(): packed as the keys of the
    // copy's book this dump holds (option-names.js), all that is kept of them once the dump is
    // read, null when the dump holds none; and the rows past the book's limit.
    optionHeld: null,
    optionBeyond: 0,
  };
  // Takes every character once, before it is joined to the carried tail.
  const optionRows = createOptionRowReader(optionKeys);
  let carry = '';
  // Where `carry` starts in the dump's text, counted in characters, one per byte of the dump as
  // unpacked.
  let carryStart = 0;
  // How many characters at the start of `carry` were judged already (they are only there to
  // be looked back at).
  let judged = 0;
  // The value of active_plugins, while it is still being read across pieces.
  let activeList = null;
  // The table of the rows on the last line judged so far, '' before the first statement, on a
  // line of another statement or when its name could not be read.
  let lineTable = '';

  // Matches from `judged` on are judged; those starting in the last LOOKAHEAD characters wait
  // for the next piece, which starts with those characters (and LOOKBEHIND before them), so
  // every match is judged exactly once, with its full context on both sides.
  const searchPiece = (text) => searchUntil(text, Math.max(judged, text.length - LOOKAHEAD));
  // The last text has no next piece to leave anything to.
  const searchLast = (text) => searchUntil(text, text.length);

  const searchUntil = (text, until) => {
    const lower = text.toLowerCase();
    const span = { from: judged, until };
    // An open list has read up to the end of the previous text, the carried part included.
    if (activeList !== null) activeList = continueActiveList(activeList, text.slice(carry.length), found);
    findEvalOfDecoded(lower, span, found);
    findSnippets(lower, span, found);
    findScripts(lower, span, found);
    findSiteAddress(lower, span, found);
    // Base64 is case-sensitive, so the runs are read from the text as it is.
    lineTable = findEncodedFiles({ text, span, found, lineTable, textStart: carryStart });
    activeList = findActiveList(text, span, found) ?? activeList;
    found.instruction ??= findInstruction(lower.slice(span.from, span.until + LONGEST_INSTRUCTION));
    const keepFrom = Math.max(0, span.until - LOOKBEHIND);
    judged = span.until - keepFrom;
    carry = text.slice(keepFrom);
    carryStart += keepFrom;
  };

  return {
    found,
    feed(piece) {
      const text = decoder.decode(piece, { stream: true });
      optionRows.feed(text);
      searchPiece(carry + text);
    },
    // The decoder is single-byte, so its flush holds nothing for the option rows.
    finish() {
      optionRows.finish();
      found.optionHeld = optionRows.held();
      found.optionBeyond = optionRows.beyond;
      searchLast(carry + decoder.decode());
    },
  };
};

// Where `needle` stands in `text`, for every place that starts inside the span.
const indexesIn = function* indexesIn(text, needle, { from, until }) {
  for (let at = text.indexOf(needle, from); at >= 0 && at < until; at = text.indexOf(needle, at + 1)) yield at;
};

const occursIn = (text, needle, { from, until }) => {
  const at = text.indexOf(needle, from);
  return at >= 0 && at < until;
};

const findEvalOfDecoded = (lower, span, found) => {
  if (found.evalOfDecoded) return;
  for (const at of indexesIn(lower, 'base64_decode', span)) {
    if (EVAL_BEFORE_DECODE.test(lower.slice(Math.max(0, at - LOOKBEHIND), at))) found.evalOfDecoded = true;
  }
};

const findSnippets = (lower, span, found) => {
  if (found.snippetRows) return;
  if (occursIn(lower, SNIPPET_POST_TYPE, span)) found.snippetRows = true;
  for (const at of indexesIn(lower, TABLE_START, span)) {
    const nameStart = at + TABLE_START.length;
    const nameEnd = lower.indexOf('`', nameStart);
    if (nameEnd > nameStart && nameEnd - nameStart < TABLE_NAME_REACH && lower.slice(nameStart, nameEnd).endsWith(SNIPPET_TABLE_END)) {
      found.snippetRows = true;
    }
  }
};

const findScripts = (lower, span, found) => {
  for (const at of indexesIn(lower, '<script', span)) {
    // The tag ends at its ">" or at the next "<", so tags never overlap and a dump made of
    // "<script" over and over costs no more than its length.
    const source = SCRIPT_SOURCE.exec(lower.slice(at, tagEnd(lower, at)));
    if (source) found.scriptHosts.add(source[1]);
  }
};

const tagEnd = (lower, at) => {
  const limit = Math.min(lower.length, at + LOOKAHEAD);
  for (let end = at + 1; end < limit; end += 1) {
    if (lower[end] === '>' || lower[end] === '<') return end;
  }
  return limit;
};

const findSiteAddress = (lower, span, found) => {
  for (const key of ['\'siteurl\'', '\'home\'']) {
    for (const at of indexesIn(lower, key, span)) {
      const address = SITE_ADDRESS.exec(lower.slice(at, at + LOOKAHEAD));
      if (address) found.siteHosts.add(withoutWww(address[1]));
    }
  }
};

// Every base64 run that starts inside the span is judged once, by its head and by the head behind
// its first line breaks. Returns the table of the last line judged, for runs in the pieces after.
//
// A run of ENCODED_MIN_LENGTH letters spans at least that many characters, each a letter or a
// backslash. So the search checks the last character of such a stretch first and jumps past any
// other character it meets, the way a string search skips (Horspool): honest rows, with a
// space or a quote every few characters, are crossed in steps of up to that length.
const findEncodedFiles = (reading) => {
  const { text, span, lineTable } = reading;
  let at = span.from;
  while (at < span.until) {
    const breaker = lastBreakerBefore(text, at, at + ENCODED_MIN_LENGTH);
    at = breaker >= 0 ? breaker + 1 : judgeStretch(reading, at);
  }
  return span.until > span.from ? tableOfLine(reading, lineStartOf(text, span.until - 1)) : lineTable;
};

// The last character in [from, to) that cannot be part of a run, or -1.
const lastBreakerBefore = (text, from, to) => {
  for (let at = to - 1; at >= from; at -= 1) {
    if (!canBeInRun(text.charCodeAt(at))) return at;
  }
  return -1;
};

const canBeInRun = (code) => IS_BASE64_LETTER[code] === 1 || code === BACKSLASH;

// Judges the runs that start from `start` up to the end of its stretch of run characters (or the
// end of the span), and returns where the stretch ends.
const judgeStretch = (reading, start) => {
  const { text, span } = reading;
  let at = start;
  for (; at < span.until && canBeInRun(text.charCodeAt(at)); at += 1) {
    if (!startsRun(text, at)) continue;
    const reachEnd = Math.min(text.length, at + RUN_REACH);
    const run = readRun(text, at, reachEnd);
    noteEncodedFile(reading, at, run);
    if (run.afterBreaks >= 0) noteEncodedFile(reading, at, readRun(text, run.afterBreaks, reachEnd));
    // No place inside a run starts another, so the search goes on from its end.
    at = run.end - 1;
  }
  return at;
};

const noteEncodedFile = (reading, runStart, head) => {
  if (head.letters < ENCODED_MIN_LENGTH) return;
  const decoded = decodeBase64(reading.text.slice(head.start, head.end).replace(ESCAPED_BREAK, ''));
  const letterAt = firstLetterOf(reading.text, head);
  const offset = reading.textStart + letterAt;
  let file = encodedFileIn(decoded);
  if (file === null && isZlibCandidate(decoded, reading.found)) {
    const budget = reading.found.zlibTrials;
    meetCandidate(budget, offset);
    const plan = planTrial(budget, offset);
    file = zlibTrialOf(decoded, budget, plan);
    recordTrial(budget, offset, plan, file);
  }
  if (file === null || reading.found.encodedFiles.has(file.rule)) return;
  const { rule, ...params } = file;
  const table = tableOfLine(reading, lineStartOf(reading.text, runStart));
  const place = { table, offset, excerpt: excerptLeadingTo(reading.text, letterAt) };
  // A run that was not tried is only placed: what it decodes to judged nothing.
  const judged = rule === ZLIB_UNCHECKED_RULE ? {} : {
    letters: head.letters,
    decodedBytes: decoded.length,
    longer: head.longer ? 1 : 0,
    decoded: shownHead(bytesOf(decoded.slice(0, SHOWN_BYTES + 1))),
  };
  const finding = { ...params, ...place, ...judged };
  const withheld = withholdingOf(table);
  reading.found.encodedFiles.set(rule, withheld === '' ? finding : withheldQuotes(finding, withheld));
};

const withholdingOf = (table) => {
  if (table === '') return WITHHELD_UNNAMED;
  return USER_TABLE.test(table) ? WITHHELD_USERS : '';
};

const withheldQuotes = (finding, withheld) => {
  const kept = { ...finding, withheld };
  for (const quote of ROW_QUOTES) delete kept[quote];
  return kept;
};

// Where the letters of a head begin, behind the escaped line breaks a run may open with: the
// place a reader finds the decoded bytes at. An escaped slash (JSON's \/) is a letter of the run.
const firstLetterOf = (text, head) => {
  let at = head.start;
  while (at < head.end && IS_BASE64_LETTER[text.charCodeAt(at)] !== 1) {
    const length = Math.max(1, escapeLength(text, at));
    if (text.charCodeAt(at + length - 1) === SLASH) break;
    at += length;
  }
  return at;
};

// The first SHOWN_BYTES of `bytes`, with CUT_MARK when more follow.
const shownHead = (bytes) => `${shownBytes(bytes.subarray(0, SHOWN_BYTES))}${bytes.length > SHOWN_BYTES ? CUT_MARK : ''}`;

const shownBytes = (bytes) => Array.from(bytes, (byte) => (
  byte >= PRINTABLE_FIRST && byte < PRINTABLE_END && !ESCAPED_PRINTABLE.has(byte)
    ? String.fromCharCode(byte)
    : `\\x${byte.toString(16).padStart(2, '0')}`
)).join('');

// A run starts at a letter or an escape that does not go on from a run before it.
const startsRun = (text, at) => {
  const before = text.charCodeAt(at - 1);
  if (IS_BASE64_LETTER[before] === 1 && letterRole(text, at - 1) !== ESCAPED_CHARACTER) return false;
  const code = text.charCodeAt(at);
  if (code === BACKSLASH) return before !== BACKSLASH && escapeLength(text, at) > 0;
  return IS_BASE64_LETTER[code] === 1 && letterRole(text, at) === DATA_LETTER;
};

// An escaped line break or slash takes 1 to ESCAPE_BACKSLASHES_MAX backslashes. Otherwise an odd
// number escapes the letter (mysqldump's \0, \Z, \t), and an even one is that many backslashes
// kept in the row, the letter after them a letter of its own. The count stops one past
// ESCAPE_BACKSLASHES_MAX, an odd number, so a longer run of backslashes escapes the letter too.
const letterRole = (text, at) => {
  let backslashes = 0;
  while (backslashes <= ESCAPE_BACKSLASHES_MAX && text.charCodeAt(at - backslashes - 1) === BACKSLASH) backslashes += 1;
  if (backslashes === 0) return DATA_LETTER;
  const code = text.charCodeAt(at);
  const isEscapable = code === SLASH || isBreakLetter(code);
  if (backslashes <= ESCAPE_BACKSLASHES_MAX && isEscapable) return ESCAPE_LETTER;
  return backslashes % 2 === 0 ? DATA_LETTER : ESCAPED_CHARACTER;
};

// The run's head from `start`: where it ends, how many base64 letters it holds, and where the
// letters behind its first group of line breaks start (-1 when there are none). Breaks before the
// first letter do not count: a value that opens with a blank line keeps its second start for the
// breaks behind its first line. It ends at the first character that is neither a letter nor an
// escape, at `reachEnd`, or where the head is complete; `longer` when the run goes on past it.
const readRun = (text, start, reachEnd) => {
  let at = start;
  let letters = 0;
  let afterBreaks = -1;
  let isInBreaks = false;
  while (at < reachEnd && letters < HEAD_LETTERS) {
    const isLetter = IS_BASE64_LETTER[text.charCodeAt(at)] === 1;
    const length = isLetter ? 1 : escapeLength(text, at);
    if (length === 0) break;
    if (!isLetter && isBreakLetter(text.charCodeAt(at + length - 1))) {
      isInBreaks = letters > 0 && afterBreaks < 0;
    } else {
      if (isInBreaks) afterBreaks = at;
      isInBreaks = false;
      letters += 1;
    }
    at += length;
  }
  return { start, end: at, letters, afterBreaks, longer: goesOn(text, at) };
};

// Whether letters follow where a head stopped: a letter, an escaped slash, or one of them behind
// up to BREAKS_LOOKED_PAST escaped line breaks. Breaks alone at the end of a value are no more run.
const goesOn = (text, at) => {
  let next = at;
  for (let breaks = 0; breaks <= BREAKS_LOOKED_PAST; breaks += 1) {
    if (IS_BASE64_LETTER[text.charCodeAt(next)] === 1) return true;
    const length = escapeLength(text, next);
    if (length === 0) return false;
    if (!isBreakLetter(text.charCodeAt(next + length - 1))) return true;
    next += length;
  }
  return false;
};

// The length of the escape whose backslashes start at `at`, 0 when none starts there.
const escapeLength = (text, at) => {
  let backslashes = 0;
  while (backslashes <= ESCAPE_BACKSLASHES_MAX && text.charCodeAt(at + backslashes) === BACKSLASH) backslashes += 1;
  if (backslashes === 0 || backslashes > ESCAPE_BACKSLASHES_MAX) return 0;
  const letter = text.charCodeAt(at + backslashes);
  return letter === SLASH || isBreakLetter(letter) ? backslashes + 1 : 0;
};

// The judgment of a base64 string in a PHP file (php-rules.js), reused: a program by its full
// header, PHP by its open tag, an archive by its first bytes in a head long enough to be one.
const encodedFileIn = (decoded) => {
  const packed = packedFileIn(decoded);
  if (packed?.signal === 'encoded_program') return { rule: 'db.encoded_program', what: packed.kind };
  if (holdsPhpOpenTag(bytesOf(decoded))) return { rule: 'db.encoded_code' };
  return packed === null ? null : { rule: 'db.encoded_archive', what: packed.kind };
};

// For rows only, a zlib stream, judged after the rest: gzcompress at level 0 stores the text as it
// is, so its <?php stays readable and the finding can say it is code. A candidate costs a trial
// unpacking, so the copy gets ZLIB_TRIAL_BUDGET of them (counted in recordTrial) and a dump
// none once its zlib finding is named (it is named once per dump anyway). Each dump that meets a
// candidate after the budget ran out is told so under "Not checked".
const isZlibCandidate = (decoded, found) => (
  !found.encodedFiles.has(ZLIB_RULE)
  && decoded.charCodeAt(0) === ZLIB_WINDOW_BYTE
  && ZLIB_LEVEL_BYTES.has(decoded.charCodeAt(1))
);

// A candidate before the point a resumed pass starts from was tried by the pass before: only the
// ones that named zlib data there are tried again (REPLAY), as if no trial were spent, and the rest
// are not tried at all (SKIP).
const zlibTrialOf = (decoded, budget, plan) => {
  if (plan === TRY) return zlibFileIn(decoded, budget.spent);
  return plan === REPLAY ? zlibFileIn(decoded, 0) : null;
};

// A replay does not count against the budget.
const recordTrial = (budget, offset, plan, file) => {
  if (plan === TRY) budget.spent = Math.min(budget.spent + 1, ZLIB_TRIAL_BUDGET);
  if (file?.rule === ZLIB_RULE) noteNamed(budget, offset);
  if (file?.rule === ZLIB_UNCHECKED_RULE) noteUntried(budget, offset);
};

const zlibFileIn = (decoded, trialsSpent) => {
  if (trialsSpent === ZLIB_TRIAL_BUDGET) return { rule: ZLIB_UNCHECKED_RULE, trials: ZLIB_TRIAL_BUDGET };
  const stream = bytesOf(decoded).subarray(ZLIB_HEADER_BYTES, ZLIB_HEADER_BYTES + TRIAL_INPUT_BYTES + ADLER_BYTES);
  const unpacked = unpackZlibHead(stream, SHOWN_BYTES + 1);
  return unpacked === null ? null : { rule: ZLIB_RULE, unpacked: shownHead(unpacked) };
};

const lineStartOf = (text, at) => (at <= 0 ? 0 : text.lastIndexOf('\n', at - 1) + 1);

// The table whose rows the line starting at `lineStart` holds. Every dumper escapes a line break
// inside a value, so a real one ends a statement or a row: mysqldump writes a statement with its
// rows on one line, MariaDB's dump and UpdraftPlus a row per line starting with "(", Sequel Ace
// its VALUES on a line of its own and each row after a comma (the forms option-rows.js reads).
// Such lines, and blank and comment lines between them, are walked up to the statement, unless a
// line ending in ";" closes a statement first. A line of any other statement (CREATE, LOCK, UPDATE)
// holds no rows of a named table. Whatever is not read as a named table is ''. A line before the
// span was judged with an earlier piece: its table is `lineTable` ('' before the dump's first line).
const tableOfLine = ({ text, span, lineTable }, lineStart) => {
  for (let at = lineStart; at >= span.from; at = at > 0 ? lineStartOf(text, at - 1) : -1) {
    at = firstOfEmptyLines(text, at, span.from);
    const head = isPlainContinuation(text, at) ? '' : headOfLine(text, at);
    if (head !== '' && !continuesStatement(head)) return insertedTable(head);
    if (closesStatementAbove(text, at)) return '';
  }
  return lineTable;
};

// The first of the empty lines above and at `at`, down to `from`: a run of them is crossed in one
// step, since none of them can close a statement or name a table.
const firstOfEmptyLines = (text, at, from) => {
  let first = at;
  while (text.charCodeAt(first) === LINE_FEED && first - 1 >= from && text.charCodeAt(first - 2) === LINE_FEED) first -= 1;
  return first;
};

// An empty line, a row and a line comment told by their first characters, so a dump made of them
// costs no slice per line. Any other line is read by continuesStatement.
const isPlainContinuation = (text, at) => {
  const first = text.charCodeAt(at);
  if (first === LINE_FEED || first === OPEN_PARENTHESIS || first === HASH) return true;
  const second = text.charCodeAt(at + 1);
  return (first === CARRIAGE_RETURN && second === LINE_FEED) || (first === HYPHEN && second === HYPHEN);
};

// The start of the line at `at`. A line longer than the head is cut with a character no name ends
// at, so that a name the cut falls in is not read as a shorter one.
const headOfLine = (text, at) => {
  const line = text.slice(at, at + STATEMENT_HEAD + 1).split('\n', 1)[0];
  return line.length > STATEMENT_HEAD ? `${line.slice(0, STATEMENT_HEAD)}${HEAD_CUT}` : line;
};

const continuesStatement = (head) => ROW_START.test(head) || VALUES_LINE.test(head) || COMMENT_LINE.test(head);

// Whether the line above the one at `at` ends with ";". A line break inside a value is always
// escaped, so such a line closes its statement, and the rows below it belong to none.
const closesStatementAbove = (text, at) => {
  let end = at - 2;
  if (text.charCodeAt(end) === CARRIAGE_RETURN) end -= 1;
  return text.charCodeAt(end) === SEMICOLON;
};

// The table an INSERT or REPLACE at the start of `head` writes to, the last part of a name with
// its database in front, without its quotes; '' for any other statement or a name of other
// characters than a table's (letters, digits, _ and $, at most 64).
const insertedTable = (head) => {
  const statement = INSERT_STATEMENT.exec(head);
  if (statement === null) return '';
  const name = statement[1].replace(NAME_QUOTES, '');
  return TABLE_NAME.test(name) && !STATEMENT_WORDS.has(name.toLowerCase()) ? name : '';
};

// The serialized list is read from the quote that opens it to the quote that closes it; it
// can be longer than LOOKAHEAD, so it may continue in the next piece. Returns what is still
// open, or null.
const findActiveList = (text, span, found) => {
  let open = null;
  for (const key of ACTIVE_LIST_KEYS) {
    for (const at of indexesIn(text, key, span)) {
      // Both marks are looked for near the key only. A search of the whole piece found, for a
      // key with no comma after it, the first quote of the piece, before the key itself.
      const near = text.slice(at + key.length, at + KEY_TO_VALUE + 1);
      const comma = near.indexOf(',');
      const quote = comma < 0 ? -1 : near.indexOf('\'', comma + 1);
      if (quote >= 0) open = continueActiveList('', text.slice(at + key.length + quote + 1), found);
    }
  }
  return open;
};

const continueActiveList = (serializedSoFar, text, found) => {
  const close = text.indexOf('\'');
  const serialized = serializedSoFar + (close < 0 ? text : text.slice(0, close));
  if (close < 0 && serialized.length < ACTIVE_PLUGINS_LIMIT) return serialized;
  for (const match of serialized.slice(0, ACTIVE_PLUGINS_LIMIT).matchAll(PLUGIN_PATH)) found.activePlugins.add(match[1]);
  return null;
};
