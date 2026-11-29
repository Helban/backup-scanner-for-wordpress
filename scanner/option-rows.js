// SPDX-License-Identifier: GPL-3.0-or-later
//
// The rows of the options tables read out of a database dump as it streams by, for the options
// whose value holds a long base64 run (unclaimed-options.js says why they matter). Worker side
// only.
//
// Every dumper escapes a line break inside a value, so a real line break ends a statement or a
// row, and each line is told apart on its own: an INSERT or REPLACE into an options table starts
// rows, a line starting with "(" goes on with the rows of an options statement left open on the
// line before (a line holding only a comment keeps it open), and any other line is passed over.
// Text that only looks like such a statement inside another value never stands at the start of a
// line. This reads the shapes dumpers write: mysqldump and mariadb-dump (with --compatible=ansi
// too), WP-CLI, UpdraftPlus, Duplicator (values in double quotes), phpMyAdmin. SQL written by hand
// in other shapes (an INSERT ... SET, a hex literal, a statement split over lines) is not read.

import { CANDIDATES_LIMIT, keyOf } from './unclaimed-options.js';

// A few kilobytes of base64: 1,024 letters decode to 768 bytes.
export const OPTION_RUN_LETTERS = 1024;
// wp_options.option_name is varchar(191).
const NAME_LIMIT = 191;
// The statement at the start of a line, read this far before it is told whether it writes to an
// options table.
const STATEMENT_HEAD = 1024;
// wp_options, wp_2_options on a multisite, and the options tables some plugins keep, with the
// same columns.
const OPTIONS_TABLE = /options$/i;
const IDENTIFIER = '(?:`[^`]*`|"[^"]*"|[\\w$]+)';
const INSERT_HEAD = new RegExp(
  '^[ \\t]*(?:insert|replace)[ \\t]+(?:(?:low_priority|delayed|high_priority|ignore)[ \\t]+)*(?:into[ \\t]+)?'
  + `(?:${IDENTIFIER}[ \\t]*\\.[ \\t]*)?(${IDENTIFIER})[ \\t]*(?:\\(([^)]*)\\)[ \\t]*)?values?\\b[ \\t]*`,
  'i',
);
const ROW_START = /^[ \t]*\(/;
const COMMENT_LINE = /^[ \t]*(?:--|#|\/\*.*\*\/[ \t;]*\r?$|\r?$)/;
const IDENTIFIER_QUOTES = /[`"]/g;
const DEFAULT_COLUMNS = { name: 1, value: 2 };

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
  const row = createRowLexer((name) => {
    const key = keyOf(name);
    const known = byKey.get(key);
    if (known !== undefined) known.rows += 1;
    else if (byKey.size < CANDIDATES_LIMIT) byKey.set(key, { example: name, rows: 1 });
    else beyond += 1;
  });

  const decide = () => {
    // An empty line, the cheap way: a dump of nothing but line breaks costs one test a line.
    if (head.length === 0) return statement.isOpen ? 'comment' : 'skip';
    const insert = INSERT_HEAD.exec(head);
    if (insert !== null && OPTIONS_TABLE.test(insert[1].replace(IDENTIFIER_QUOTES, ''))) {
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
    return statement.isOpen && COMMENT_LINE.test(head) ? 'comment' : 'skip';
  };

  const endLine = () => {
    if (mode === 'head') mode = decide();
    if (mode !== 'comment') statement.isOpen = mode === 'rows' && row.endsOpen();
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

// Which fields of a row are the name and the value: from the column list when the statement has
// one, else WordPress's order (option_id, option_name, option_value, autoload). A list without
// both columns is not the options table's shape.
const columnsOf = (columnList) => {
  if (columnList === undefined) return DEFAULT_COLUMNS;
  const columns = columnList.split(',').map((column) => column.trim().replace(IDENTIFIER_QUOTES, '').toLowerCase());
  const name = columns.indexOf('option_name');
  const value = columns.indexOf('option_value');
  return name < 0 || value < 0 ? null : { name, value };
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
