// SPDX-License-Identifier: GPL-3.0-or-later
//
// Options that hold a long base64 value and whose name no file of the copy mentions. A plugin
// names its options in its code, even when it builds the full name at run time, so the first
// NAME_KEY_LENGTH characters of an honest option's name stand in some file of the copy; an option
// holding kilobytes of base64 that nothing in the copy names is read, if at all, by code that is
// not in the copy's files. Measured before it was built (tools/wp-zip-scan/option-rule in the
// author's workshop, 2026-11-29): six honest copies, a plugin-heavy one and one with 32 of 54
// plugins uninstalled among them, had no options row with a base64 run of 256 letters or more,
// and the rows their uninstalled plugins left behind held runs of 128 letters at most.
// Worker side only.
//
// Two parts. createOptionRowReader reads the rows of the options tables out of the dump as it
// streams by and keeps the names of those whose value holds a run of OPTION_RUN_LETTERS base64
// letters. findUnclaimedNames then reads the copy's text files once, only when there is such a
// name, and returns the names whose key stands in none of them.

import { isReadable, streamWholeFile } from './entries.js';

// A few kilobytes of base64: 1,024 letters decode to 768 bytes.
export const OPTION_RUN_LETTERS = 1024;
// Every prefix longer than this contains it, so a name is claimed when this much of its start
// stands in a file (the whole name when it is shorter).
export const NAME_KEY_LENGTH = 8;
// wp_options.option_name is varchar(191).
const NAME_LIMIT = 191;
// Names kept for the lookup; any past this are counted as unclaimed without one.
export const CANDIDATES_LIMIT = 1024;
// The statement at the start of a line, read this far before it is told whether it writes to an
// options table.
const STATEMENT_HEAD = 1024;
// wp_options, and wp_2_options and so on on a multisite.
const OPTIONS_TABLE = /options$/i;
const INSERT_HEAD = /^[ \t]*(?:insert|replace)[ \t]+(?:(?:low_priority|delayed|high_priority|ignore)[ \t]+)*(?:into[ \t]+)?(?:(?:`[^`]*`|[\w$]+)[ \t]*\.[ \t]*)?(`[^`]*`|[\w$]+)[ \t]*(?:\(([^)]*)\)[ \t]*)?values\b[ \t]*/i;
const ROW_START = /^[ \t]*\(/;
const DEFAULT_COLUMNS = { name: 1, value: 2 };

const BASE64_LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const IS_BASE64_LETTER = new Uint8Array(256);
for (const letter of BASE64_LETTERS) IS_BASE64_LETTER[letter.charCodeAt(0)] = 1;
// mysqldump's escapes inside a quoted value; any other escaped character stands for itself.
const SQL_ESCAPES = new Map([['n', '\n'], ['r', '\r'], ['t', '\t'], ['0', '\0'], ['Z', '\x1a'], ['b', '\b']]);

// The copy's files a name may stand in, as the measurement read them.
const CLAIM_EXTENSIONS = ['.php', '.js', '.json', '.inc', '.module', '.html', '.txt', '.xml', '.yml', '.yaml'];
const CLAIM_FILE_LIMIT_BYTES = 8 * 1024 * 1024;

// feed(text) piece by piece, as latin1, then finish(). `candidates()` returns the names of the
// rows whose value held a long enough run, and `beyond` counts those past CANDIDATES_LIMIT.
//
// Every dumper escapes a line break inside a value, so a real line break ends a statement or a
// row, and each line is told apart on its own: an INSERT into an options table starts rows, a line
// starting with "(" goes on with the rows of an options statement left open on the line before,
// and any other line is passed over. Text that only looks like such a statement inside another
// value never stands at the start of a line.
export const createOptionRowReader = () => {
  const names = new Set();
  let beyond = 0;
  let head = '';
  let mode = 'head';
  let statement = { isOpen: false, columns: DEFAULT_COLUMNS };
  const row = createRowLexer((name) => {
    if (names.has(name)) return;
    if (names.size < CANDIDATES_LIMIT) names.add(name);
    else beyond += 1;
  });

  const decide = () => {
    const insert = INSERT_HEAD.exec(head);
    if (insert !== null && OPTIONS_TABLE.test(insert[1].replaceAll('`', ''))) {
      const columns = columnsOf(insert[2]);
      if (columns === null) return 'skip';
      statement = { isOpen: true, columns };
      row.startLine(columns);
      row.read(head.slice(insert.index + insert[0].length));
      return 'rows';
    }
    if (statement.isOpen && ROW_START.test(head)) {
      row.startLine(statement.columns);
      row.read(head);
      return 'rows';
    }
    return 'skip';
  };

  const endLine = () => {
    if (mode === 'head') mode = decide();
    statement.isOpen = mode === 'rows' && row.endsOpen();
    head = '';
    mode = 'head';
  };

  return {
    feed(text) {
      let at = 0;
      while (at < text.length) {
        const lineEnd = text.indexOf('\n', at);
        const end = lineEnd < 0 ? text.length : lineEnd;
        if (mode === 'head') {
          const taken = Math.min(end, at + STATEMENT_HEAD - head.length);
          head += text.slice(at, taken);
          at = taken;
          if (head.length >= STATEMENT_HEAD) mode = decide();
        } else {
          if (mode === 'rows') row.read(text.slice(at, end));
          at = end;
        }
        if (at === lineEnd) {
          endLine();
          at += 1;
        }
      }
    },
    finish() {
      if (mode === 'head' && head.length > 0) mode = decide();
      row.endRow();
    },
    candidates: () => [...names],
    get beyond() {
      return beyond;
    },
  };
};

// Which fields of a row are the name and the value: from the column list when the statement has
// one, else WordPress's order (option_id, option_name, option_value, autoload). A list without
// both columns is not the options table's shape.
const columnsOf = (columnList) => {
  if (columnList === undefined) return DEFAULT_COLUMNS;
  const columns = columnList.split(',').map((column) => column.trim().replaceAll('`', '').toLowerCase());
  const name = columns.indexOf('option_name');
  const value = columns.indexOf('option_value');
  return name < 0 || value < 0 ? null : { name, value };
};

// The rows of one line, character by character: quotes, SQL escapes, the doubled quote, fields
// and tuples. `onCandidate(name)` is called for a row whose value holds a long enough run.
const createRowLexer = (onCandidate) => {
  let columns = DEFAULT_COLUMNS;
  let isInTuple = false;
  let field = 0;
  let isInString = false;
  let isEscaped = false;
  let isQuoteAfter = false;
  let lastOutside = '';
  let name = '';
  const value = createRunCounter();

  const endRow = () => {
    if (isInTuple && value.longest() >= OPTION_RUN_LETTERS) onCandidate(name);
    isInTuple = false;
    isInString = false;
    isEscaped = false;
    isQuoteAfter = false;
    field = 0;
    name = '';
    value.reset();
  };

  const take = (character) => {
    if (field === columns.name && name.length < NAME_LIMIT) name += character;
    else if (field === columns.value) value.take(character);
  };

  const readOutside = (character) => {
    if (character === ' ' || character === '\t' || character === '\r') return;
    lastOutside = character;
    if (!isInTuple) {
      if (character === '(') isInTuple = true;
      return;
    }
    if (character === '\'') isInString = true;
    else if (character === ',') field += 1;
    else if (character === ')') endRow();
  };

  return {
    startLine(lineColumns) {
      columns = lineColumns;
      lastOutside = '';
      endRow();
    },
    read(text) {
      for (let at = 0; at < text.length; at += 1) {
        const character = text[at];
        if (isQuoteAfter) {
          isQuoteAfter = false;
          if (character === '\'') {
            take('\'');
            continue;
          }
          isInString = false;
        }
        if (!isInString) {
          readOutside(character);
        } else if (isEscaped) {
          isEscaped = false;
          take(SQL_ESCAPES.get(character) ?? character);
        } else if (character === '\\') {
          isEscaped = true;
        } else if (character === '\'') {
          isQuoteAfter = true;
        } else {
          take(character);
        }
      }
    },
    // A statement goes on to the next line unless it ended there.
    endsOpen: () => lastOutside !== ';',
    endRow,
  };
};

// The longest base64 run of a value, read as the database stores it (after the dump's escapes).
// Line breaks inside a run do not end it, as base64_decode skips them; neither do the JSON escapes
// \n, \r and \/ that a value written as JSON keeps (\/ is a letter).
const createRunCounter = () => {
  let current = 0;
  let longest = 0;
  let isAfterBackslash = false;
  return {
    take(character) {
      if (isAfterBackslash) {
        isAfterBackslash = false;
        if (character === 'n' || character === 'r') return;
        if (character !== '/') current = 0;
      } else if (character === '\\') {
        isAfterBackslash = true;
        return;
      }
      if (character === '\n' || character === '\r') return;
      if (IS_BASE64_LETTER[character.charCodeAt(0)] === 1) {
        current += 1;
        if (current > longest) longest = current;
      } else {
        current = 0;
      }
    },
    longest: () => longest,
    reset() {
      current = 0;
      longest = 0;
      isAfterBackslash = false;
    },
  };
};

// The names among `names` whose key stands in none of the copy's text files, in their order.
export const findUnclaimedNames = async (container, names) => {
  const keys = new Map();
  for (const name of names) keys.set(name, keyOf(name));
  const search = createKeySearch(new Set(keys.values()));
  for (const entry of claimFiles(container.archive.entries)) {
    if (search.isDone()) break;
    let carry = '';
    const decoder = new TextDecoder('latin1');
    // A file that cannot be read whole has its own finding from the first-bytes or the code
    // check; what of it was read still counts.
    await streamWholeFile(container, entry, (piece) => {
      const text = carry + decoder.decode(piece, { stream: true });
      search.scan(text);
      carry = text.slice(-(NAME_KEY_LENGTH - 1));
    });
  }
  return names.filter((name) => !search.found(keys.get(name)));
};

const keyOf = (name) => name.slice(0, NAME_KEY_LENGTH);

const claimFiles = function* claimFiles(entries) {
  for (const entry of entries) {
    if (entry.isDirectory || entry.isSymlink || !isReadable(entry) || entry.uncompressedSize > CLAIM_FILE_LIMIT_BYTES) continue;
    const lower = entry.name.toLowerCase();
    if (CLAIM_EXTENSIONS.some((extension) => lower.endsWith(extension))) yield entry;
  }
};

// Looks for a set of keys of up to NAME_KEY_LENGTH characters in text, all at once: one table
// lookup per character for each key length present, then a set lookup where the first two
// characters of some key stand (the first one, for keys of one character). Many keys cost about
// as much as one. An empty name has no key and stands nowhere.
const createKeySearch = (keys) => {
  const byLength = new Map();
  let left = 0;
  for (const key of keys) {
    if (key.length === 0) continue;
    if (!byLength.has(key.length)) byLength.set(key.length, { keys: new Set(), pairs: new Uint8Array(PAIRS) });
    const group = byLength.get(key.length);
    group.keys.add(key);
    group.pairs[pairOf(key, 0, key.length)] = 1;
    left += 1;
  }
  const found = new Set();
  return {
    scan(text) {
      for (const [length, group] of byLength) {
        if (group.keys.size === 0) continue;
        for (let at = 0; at + length <= text.length; at += 1) {
          if (group.pairs[pairOf(text, at, length)] !== 1) continue;
          const candidate = text.slice(at, at + length);
          if (!group.keys.delete(candidate)) continue;
          found.add(candidate);
          left -= 1;
          if (group.keys.size === 0) break;
        }
      }
    },
    isDone: () => left === 0,
    found: (key) => found.has(key),
  };
};

// The two characters at `at` (one when keys are one character long) as an index into a table of
// PAIRS; latin1 text has no character past 255.
const PAIRS = 256 * 256;
const pairOf = (text, at, length) => ((text.charCodeAt(at) & 0xff) << 8) | (length > 1 ? text.charCodeAt(at + 1) & 0xff : 0);
