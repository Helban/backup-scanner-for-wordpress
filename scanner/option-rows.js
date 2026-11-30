// SPDX-License-Identifier: GPL-3.0-or-later
//
// The rows of the options tables read out of a database dump as it streams by, for the options
// whose value holds a long base64 run (unclaimed-options.js says why they matter). Worker side
// only.
//
// The dumpers this was checked with escape a line break inside a value, so a real line break ends
// a statement or a row, and each line is told apart on its own: an INSERT or REPLACE into an
// options table starts rows (its VALUES may stand on the next line), a line starting with "(" or
// ",(" goes on with the rows of an options statement no ";" ended on the line before (a line of
// only a "--" or "#" comment, an empty line, or a "/* */" comment shorter than STATEMENT_HEAD keeps
// it open), and any other line is passed over. Text that only looks like such a statement inside
// another value never stands at the start of a line. The columns come from the statement's column
// list, else from the table's CREATE TABLE earlier in the dump (option-tables.js), else
// WordPress's order. docs/rules.md names the dumpers checked and the shapes that are not read.

import { CANDIDATES_LIMIT, keyOf } from './unclaimed-options.js';
import { IDENTIFIER, columnsOf, createTableShapes, tableKeyOf } from './option-tables.js';
import { OPTION_RUN_LETTERS, createRowLexer } from './option-row-lexer.js';

export { OPTION_RUN_LETTERS };

// The start of a line, read this far before it is told what it is. It must not be longer than
// OPTION_RUN_LETTERS: finish() leaves a last line shorter than this undecided, which is right only
// while such a line cannot hold a long enough run.
const STATEMENT_HEAD = 1024;
// wp_options, wp_2_options on a multisite, and the options tables some plugins keep.
const OPTIONS_TABLE = /options$/;
const TABLE = `(?:(${IDENTIFIER})[ \\t]*\\.[ \\t]*)?(${IDENTIFIER})`;
// Group 1 the database, 2 the table, 3 the column list, 4 the VALUES word (none when the line ends
// before it, as Sequel Ace writes it).
const INSERT_HEAD = new RegExp(
  '^[ \\t]*(?:insert|replace)[ \\t]+(?:(?:low_priority|delayed|high_priority|ignore)[ \\t]+)*(?:into[ \\t]+)?'
  + `${TABLE}[ \\t]*(?:\\(([^)]*)\\)[ \\t]*)?(?:(values?)\\b[ \\t]*|\\r?$)`,
  'i',
);
const VALUES_LINE = /^[ \t]*values?\b[ \t]*/i;
const CREATE_HEAD = new RegExp(`^[ \\t]*create[ \\t]+table[ \\t]+(?:if[ \\t]+not[ \\t]+exists[ \\t]+)?${TABLE}[ \\t]*\\([ \\t]*\\r?$`, 'i');
const DROP_HEAD = new RegExp(`^[ \\t]*drop[ \\t]+table[ \\t]+(?:if[ \\t]+exists[ \\t]+)?${TABLE}`, 'i');
const ROW_START = /^[ \t]*,?[ \t]*\(/;
const COMMENT_LINE = /^[ \t]*(?:--|#|\/\*.*\*\/[ \t;]*\r?$|\r?$)/;
// The first visible character of a line that may start one of the lines above; any other line is
// passed over before it is buffered, which is most lines of a dump.
const MAY_START_STATEMENT = new Set(['i', 'I', 'r', 'R', 'c', 'C', 'd', 'D']);
const MAY_GO_ON = new Set(['(', ',', '-', '#', '/', '\r']);
// An INSERT, REPLACE, CREATE or DROP names its table within this many characters of the line's
// start (the longest modifiers, a database name and a table name of 64 characters each, both
// quoted). A line that names no options table there is passed over, whether it came whole or cut.
const TABLE_NAME_REACH = 256;
const OPTIONS_WORD = /options/i;

const isOptionsTable = (table) => OPTIONS_TABLE.test(tableKeyOf(undefined, table));
const firstVisible = (text, at, end) => {
  let first = at;
  while (first < end && (text[first] === ' ' || text[first] === '\t')) first += 1;
  return first;
};
// Blanks to the line's end, a Windows line end's carriage return counted with them.
const isBlankToTheEnd = (text, at, end) => {
  const first = firstVisible(text, at, end);
  return first === end || (first === end - 1 && text[first] === '\r');
};

// The name keys (unclaimed-options.js keyOf) a copy keeps for the lookup, shared by all its dumps,
// each with the first name seen with it: a key one dump took costs nothing in the next, and a copy
// of thousands of dumps holds no more names than one dump. indexOf() is -1 once the book is full.
export const createKeyBook = () => {
  const indexByKey = new Map();
  const entries = [];
  return {
    indexOf(name) {
      const key = keyOf(name);
      const known = indexByKey.get(key);
      if (known !== undefined) return known;
      if (entries.length >= CANDIDATES_LIMIT) return -1;
      indexByKey.set(key, entries.length);
      entries.push({ key, example: name });
      return entries.length - 1;
    },
    entry: (index) => entries[index],
    get size() {
      return entries.length;
    },
  };
};

// A dump's keys with their rows, from the book and the dump's rows per key: each key's first name
// the copy saw, and how many of the dump's rows had it.
export const candidatesOf = (book, rowsByIndex) => {
  const held = [];
  if (rowsByIndex === null) return held;
  for (let index = 0; index < book.size; index += 1) {
    if (rowsByIndex[index] > 0) held.push({ ...book.entry(index), rows: rowsByIndex[index] });
  }
  return held;
};

// feed(text) piece by piece, as latin1, then finish(). `candidates()` returns, for each name key
// of this dump, the first name the copy saw with it and how many of this dump's rows had it;
// `beyond` counts the rows whose key found the copy's book full.
export const createOptionRowReader = (book = createKeyBook()) => {
  // Rows per key of the book; only a dump that holds such rows gets one.
  let rowsByIndex = null;
  let beyond = 0;
  let head = '';
  let mode = 'head';
  const statement = { isOpen: false, isAwaitingValues: false, columns: null };
  const tables = createTableShapes();
  const row = createRowLexer((name) => {
    const index = book.indexOf(name);
    if (index < 0) {
      beyond += 1;
      return;
    }
    rowsByIndex ??= new Uint32Array(CANDIDATES_LIMIT);
    rowsByIndex[index] += 1;
  });

  const openRows = (columns, rest) => {
    statement.columns = columns;
    row.startLine(columns);
    row.read(rest);
    return 'rows';
  };

  const decide = () => {
    if (tables.isReading()) {
      const read = tables.readLine(head);
      if (read !== null) return read;
    }
    if (statement.isAwaitingValues) {
      const values = VALUES_LINE.exec(head);
      return values === null ? 'skip' : openRows(statement.columns, head.slice(values[0].length));
    }
    // An empty line, the cheap way: a dump of nothing but line breaks costs one test a line.
    if (head.length === 0) return statement.isOpen ? 'comment' : 'skip';
    const first = firstVisible(head, 0, head.length);
    // STATEMENT_HEAD blanks and nothing seen yet: the rest of the line decides (endLine). Blank to
    // its end, it is an empty line; anything else on it is not looked at, the way quickMode()
    // judges such a line when it comes whole.
    if (first === STATEMENT_HEAD) return 'blanks';
    // Inside an open statement a row or a comment is told by its first character, before the
    // longer tests below; a line of spaces counts as empty.
    if (statement.isOpen && MAY_GO_ON.has(head[first] ?? '\r')) {
      if (head[first] !== '(' && !ROW_START.test(head)) return COMMENT_LINE.test(head) ? 'comment' : 'skip';
      return openRows(statement.columns, head);
    }
    if (!MAY_START_STATEMENT.has(head[first]) || !OPTIONS_WORD.test(head.slice(first, first + TABLE_NAME_REACH))) return 'skip';
    return readStatement();
  };

  const readStatement = () => {
    const insert = INSERT_HEAD.exec(head);
    if (insert !== null && isOptionsTable(insert[2])) {
      const columns = insert[3] === undefined ? tables.columnsOf(tableKeyOf(insert[1], insert[2])) : columnsOf(insert[3].split(','));
      if (columns === null) return 'skip';
      if (insert[4] === undefined) {
        statement.columns = columns;
        return 'awaiting';
      }
      return openRows(columns, head.slice(insert.index + insert[0].length));
    }
    const create = CREATE_HEAD.exec(head);
    if (create !== null && isOptionsTable(create[2])) tables.start(tableKeyOf(create[1], create[2]));
    const drop = DROP_HEAD.exec(head);
    if (drop !== null) tables.drop(tableKeyOf(drop[1], drop[2]));
    return 'skip';
  };

  const endLine = () => {
    if (mode === 'head') mode = decide();
    if (mode === 'blanks') mode = statement.isOpen ? 'comment' : 'skip';
    if (mode !== 'comment') {
      statement.isOpen = mode === 'rows' && row.endsOpen();
      statement.isAwaitingValues = mode === 'awaiting';
    }
    head = '';
    mode = 'head';
  };

  // The mode most lines take from their first characters, before anything is buffered, or null
  // when decide() has to read the line; each answer is the one decide() would give. A line of
  // blanks that ends in this piece is empty; a row at the very start of a line in an open statement
  // goes to the rows; any other line is passed over by its first character or, for a statement,
  // because no options table is named where the table's name stands.
  const quickMode = (text, at, end) => {
    if (tables.isReading() || statement.isAwaitingValues) return null;
    const first = firstVisible(text, at, end);
    if (first === end) {
      if (end === text.length) return null;
      return statement.isOpen ? 'comment' : 'skip';
    }
    if (statement.isOpen && MAY_GO_ON.has(text[first])) {
      if (first !== at || text[first] !== '(') return null;
      row.startLine(statement.columns);
      return 'rows';
    }
    if (!MAY_START_STATEMENT.has(text[first])) return 'skip';
    const reach = Math.min(end, first + TABLE_NAME_REACH);
    // A line cut by the piece before the reach is told apart by decide() once it is whole.
    if (reach === text.length && reach - first < TABLE_NAME_REACH) return null;
    return OPTIONS_WORD.test(text.slice(first, reach)) ? null : 'skip';
  };

  return {
    feed(text) {
      let at = 0;
      while (at < text.length) {
        const lineEnd = text.indexOf('\n', at);
        const end = lineEnd < 0 ? text.length : lineEnd;
        if (mode === 'head' && head.length === 0) mode = quickMode(text, at, end) ?? 'head';
        if (mode === 'head') {
          const taken = Math.min(end, at + STATEMENT_HEAD - head.length);
          head += text.slice(at, taken);
          at = taken;
          if (head.length >= STATEMENT_HEAD) mode = decide();
        } else {
          if (mode === 'rows') row.read(text.slice(at, end));
          if (mode === 'blanks' && !isBlankToTheEnd(text, at, end)) mode = 'skip';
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
    candidates: () => candidatesOf(book, rowsByIndex),
    // The rows per key of the book; null for a dump that holds no such row.
    get rowsByIndex() {
      return rowsByIndex;
    },
    get beyond() {
      return beyond;
    },
  };
};
