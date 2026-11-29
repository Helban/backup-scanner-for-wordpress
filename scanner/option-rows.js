// SPDX-License-Identifier: GPL-3.0-or-later
//
// The rows of the options tables read out of a database dump as it streams by, for the options
// whose value holds a long base64 run (unclaimed-options.js says why they matter). Worker side
// only.
//
// Every dumper escapes a line break inside a value, so a real line break ends a statement or a
// row, and each line is told apart on its own: an INSERT or REPLACE into an options table starts
// rows, a line starting with "(" goes on with the rows of an options statement no ";" ended on the
// line before (a line of only a "--" or "#" comment, an empty line, or a "/* */" comment shorter
// than STATEMENT_HEAD keeps it open), and any other line is passed over. Text that only looks
// like such a statement inside another value never stands at the start of a line. The columns
// come from the statement's column list, else from the table's CREATE TABLE earlier in the dump,
// else WordPress's order. This reads the shapes dumpers write: mysqldump and mariadb-dump (with
// --compatible=ansi too), WP-CLI, phpMyAdmin, UpdraftPlus, Duplicator (values in double quotes),
// BackWPup, WPvivid. SQL written by hand in other shapes is not read (docs/rules.md lists them).

import { CANDIDATES_LIMIT, keyOf } from './unclaimed-options.js';

// A few kilobytes of base64: 1,024 letters decode to 768 bytes.
export const OPTION_RUN_LETTERS = 1024;
// wp_options.option_name is varchar(191).
const NAME_LIMIT = 191;
// The start of a line, read this far before it is told what it is. It must not be longer than
// OPTION_RUN_LETTERS: finish() leaves a last line shorter than this undecided, which is right only
// while such a line cannot hold a long enough run.
const STATEMENT_HEAD = 1024;
// wp_options, wp_2_options on a multisite, and the options tables some plugins keep.
const OPTIONS_TABLE = /options$/;
const IDENTIFIER = '(?:`[^`]*`|"[^"]*"|[\\w$]+)';
const INSERT_HEAD = new RegExp(
  '^[ \\t]*(?:insert|replace)[ \\t]+(?:(?:low_priority|delayed|high_priority|ignore)[ \\t]+)*(?:into[ \\t]+)?'
  + `(?:${IDENTIFIER}[ \\t]*\\.[ \\t]*)?(${IDENTIFIER})[ \\t]*(?:\\(([^)]*)\\)[ \\t]*)?values?\\b[ \\t]*`,
  'i',
);
const CREATE_HEAD = new RegExp(`^[ \\t]*create[ \\t]+table[ \\t]+(?:if[ \\t]+not[ \\t]+exists[ \\t]+)?(?:${IDENTIFIER}[ \\t]*\\.[ \\t]*)?(${IDENTIFIER})[ \\t]*\\([ \\t]*\\r?$`, 'i');
// A line of a CREATE TABLE: indented, a column's name in quotes (SHOW CREATE TABLE quotes every
// one), or a word of NOT_A_COLUMN.
const COLUMN_LINE = /^[ \t]+(`[^`]*`|"[^"]*"|\w+)[ \t]/;
const isQuoted = (identifier) => identifier[0] === '`' || identifier[0] === '"';
const NOT_A_COLUMN = new Set(['primary', 'key', 'unique', 'index', 'constraint', 'fulltext', 'spatial', 'foreign', 'check', 'period']);
const CREATE_END = /^[ \t]*\)/;
const ROW_START = /^[ \t]*\(/;
const COMMENT_LINE = /^[ \t]*(?:--|#|\/\*.*\*\/[ \t;]*\r?$|\r?$)/;
const IDENTIFIER_QUOTES = /[`"]/g;
const DEFAULT_COLUMNS = { name: 1, value: 2 };
// The first visible character of a line that may start one of the lines above; any other line is
// passed over before it is buffered, which is most lines of a dump.
const MAY_START_STATEMENT = new Set(['i', 'I', 'r', 'R', 'c', 'C']);
const MAY_GO_ON = new Set(['(', '-', '#', '/', '\r']);
// An INSERT, REPLACE or CREATE names its table within this many characters of the line's start
// (the longest modifiers, a database name and a table name of 64 characters each, both quoted).
const TABLE_NAME_REACH = 256;
const OPTIONS_WORD = /options/i;

const BASE64_LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const IS_BASE64_LETTER = new Uint8Array(256);
for (const letter of BASE64_LETTERS) IS_BASE64_LETTER[letter.charCodeAt(0)] = 1;
// mysqldump's escapes inside a quoted value; any other escaped character stands for itself.
const SQL_ESCAPES = new Map([['n', '\n'], ['r', '\r'], ['t', '\t'], ['0', '\0'], ['Z', '\x1a'], ['b', '\b']]);

// feed(text) piece by piece, as latin1, then finish(). `candidates()` returns, for each name key
// (unclaimed-options.js keyOf), the first name seen with it and how many rows had it; `beyond`
// counts the rows whose key came after CANDIDATES_LIMIT keys.
export const createOptionRowReader = () => {
  const byKey = new Map();
  let beyond = 0;
  let head = '';
  let mode = 'head';
  let statement = { isOpen: false, columns: DEFAULT_COLUMNS };
  const tables = createTableShapes();
  const row = createRowLexer((name) => {
    const key = keyOf(name);
    const known = byKey.get(key);
    if (known !== undefined) known.rows += 1;
    else if (byKey.size < CANDIDATES_LIMIT) byKey.set(key, { example: name, rows: 1 });
    else beyond += 1;
  });

  const decide = () => {
    if (tables.isReading()) {
      const read = tables.readLine(head);
      if (read !== null) return read;
    }
    // An empty line, the cheap way: a dump of nothing but line breaks costs one test a line.
    if (head.length === 0) return statement.isOpen ? 'comment' : 'skip';
    // Inside an open statement a row or a comment is told by its first character, before the
    // longer tests below.
    if (statement.isOpen && MAY_GO_ON.has(head.trimStart()[0] ?? '\r')) {
      if (!ROW_START.test(head)) return COMMENT_LINE.test(head) ? 'comment' : 'skip';
      row.startLine(statement.columns);
      row.read(head);
      return 'rows';
    }
    const insert = INSERT_HEAD.exec(head);
    if (insert !== null && OPTIONS_TABLE.test(tableKeyOf(insert[1]))) {
      const columns = insert[2] === undefined ? tables.columnsOf(tableKeyOf(insert[1])) : columnsOf(insert[2].split(','));
      if (columns === null) return 'skip';
      statement = { isOpen: true, columns };
      row.startLine(columns);
      row.read(head.slice(insert.index + insert[0].length));
      return 'rows';
    }
    const create = CREATE_HEAD.exec(head);
    if (create !== null && OPTIONS_TABLE.test(tableKeyOf(create[1]))) tables.start(tableKeyOf(create[1]));
    return 'skip';
  };

  const endLine = () => {
    if (mode === 'head') mode = decide();
    if (mode !== 'comment') statement.isOpen = mode === 'rows' && row.endsOpen();
    head = '';
    mode = 'head';
  };

  // Most lines of a dump are passed over before anything is buffered: by their first character, or,
  // for a statement, because no options table is named where the table's name stands.
  const passesOver = (text, at, end) => {
    let first = at;
    while (first < end && (text[first] === ' ' || text[first] === '\t')) first += 1;
    if (first === end || tables.isReading()) return false;
    if (statement.isOpen && MAY_GO_ON.has(text[first])) return false;
    if (!MAY_START_STATEMENT.has(text[first])) return true;
    const reach = Math.min(end, first + TABLE_NAME_REACH);
    // A line cut by the piece before the reach is not told apart yet.
    if (reach === text.length && reach - first < TABLE_NAME_REACH) return false;
    return !OPTIONS_WORD.test(text.slice(first, reach));
  };

  return {
    feed(text) {
      let at = 0;
      while (at < text.length) {
        const lineEnd = text.indexOf('\n', at);
        const end = lineEnd < 0 ? text.length : lineEnd;
        if (mode === 'head' && head.length === 0 && passesOver(text, at, end)) mode = 'skip';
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
    // A last line shorter than STATEMENT_HEAD is never decided, and needs not be: it cannot hold a
    // run of OPTION_RUN_LETTERS. A row the dump cuts off is ended here.
    finish() {
      row.endRow();
    },
    candidates: () => [...byKey].map(([key, { example, rows }]) => ({ key, example, rows })),
    get beyond() {
      return beyond;
    },
  };
};

// A table's name as one key: without quotes and in lower case (MySQL compares them so on the
// file systems dumps come from).
const tableKeyOf = (identifier) => identifier.replace(IDENTIFIER_QUOTES, '').toLowerCase();

// Which fields of a row are the name and the value, from the columns in their order. Without both
// columns it is not the options table's shape.
const columnsOf = (columns) => {
  const names = columns.map((column) => column.trim().replace(IDENTIFIER_QUOTES, '').toLowerCase());
  const name = names.indexOf('option_name');
  const value = names.indexOf('option_value');
  return name < 0 || value < 0 ? null : { name, value };
};

// The columns of the options tables the dump creates, one per line of its CREATE TABLE, as every
// dumper writes it (SHOW CREATE TABLE's layout). A table the dump does not create has WordPress's
// order. readLine() returns 'skip' for a line of the CREATE TABLE, and null for a line that is
// none (a CREATE TABLE never closed): its reading then ends, and the line is read as any other.
const createTableShapes = () => {
  const shapes = new Map();
  let reading = null;
  return {
    isReading: () => reading !== null,
    start(table) {
      reading = { table, columns: [] };
    },
    readLine(line) {
      if (CREATE_END.test(line)) {
        shapes.set(reading.table, columnsOf(reading.columns));
        reading = null;
        return 'skip';
      }
      const column = COLUMN_LINE.exec(line);
      const isKeyword = column !== null && !isQuoted(column[1]) && NOT_A_COLUMN.has(column[1].toLowerCase());
      if (column === null || (!isQuoted(column[1]) && !isKeyword)) {
        reading = null;
        return null;
      }
      if (!isKeyword) reading.columns.push(column[1]);
      return 'skip';
    },
    columnsOf: (table) => (shapes.has(table) ? shapes.get(table) : DEFAULT_COLUMNS),
  };
};

// The rows of one line, character by character: strings in single or double quotes, SQL escapes,
// a doubled quote, fields, brackets inside a field, and tuples. `onCandidate(name)` is called for
// a row whose value holds a long enough run.
const createRowLexer = (onCandidate) => {
  let columns = DEFAULT_COLUMNS;
  let depth = 0;
  let field = 0;
  let quote = '';
  let isEscaped = false;
  let isQuoteAfter = false;
  let isEnded = false;
  let name = '';
  const value = createRunCounter();

  const endRow = () => {
    if (depth > 0 && value.longest() >= OPTION_RUN_LETTERS) onCandidate(name);
    depth = 0;
    quote = '';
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
    if (depth === 0) {
      // After the ";" that ends the statement, the rest of the line is no row of it.
      if (isEnded) return;
      if (character === '(') depth = 1;
      else if (character === ';') isEnded = true;
      return;
    }
    if (character === '\'' || character === '"') quote = character;
    else if (character === '(') depth += 1;
    else if (character === ',' && depth === 1) field += 1;
    else if (character === ')' && depth === 1) endRow();
    else if (character === ')') depth -= 1;
  };

  const readInString = (character) => {
    if (isEscaped) {
      isEscaped = false;
      take(SQL_ESCAPES.get(character) ?? character);
    } else if (character === '\\') {
      isEscaped = true;
    } else if (character === quote) {
      isQuoteAfter = true;
    } else {
      take(character);
    }
  };

  return {
    startLine(lineColumns) {
      columns = lineColumns;
      isEnded = false;
      endRow();
    },
    read(text) {
      for (let at = 0; at < text.length; at += 1) {
        const character = text[at];
        if (isQuoteAfter) {
          isQuoteAfter = false;
          if (character === quote) {
            take(character);
            continue;
          }
          quote = '';
        }
        if (quote === '') readOutside(character);
        else readInString(character);
      }
    },
    // A statement goes on to the next line unless a ";" outside its rows ended it there.
    endsOpen: () => !isEnded,
    endRow,
  };
};

// The longest base64 run of a value, read as the database stores it (after the dump's escapes).
// Line breaks the dump escapes inside a run do not end it, as base64_decode skips them; neither do
// the JSON escapes \n, \r and \/ that a value written as JSON keeps (\/ is a letter). A line break
// the dump does not escape ends the row, as the reader goes by lines.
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
