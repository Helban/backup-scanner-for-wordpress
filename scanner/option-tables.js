// SPDX-License-Identifier: GPL-3.0-or-later
//
// The tables of a dump as option-rows.js needs them: a table's name as one key, and which fields
// of its rows hold an option's name and value, from the dump's CREATE TABLE when there is one.
// Worker side only.

// A table's name, a database's name: in backticks, in double quotes (ANSI_QUOTES) or bare.
export const IDENTIFIER = '(?:`[^`]*`|"[^"]*"|[\\w$]+)';
const IDENTIFIER_QUOTES = /[`"]/g;
// WordPress's order: option_id, option_name, option_value, autoload.
export const DEFAULT_COLUMNS = { name: 1, value: 2 };

// A line of a CREATE TABLE: indented, a column's name in quotes (SHOW CREATE TABLE quotes every
// one; a dump written with --skip-quote-names leaves them bare, and its tables have WordPress's
// order then), or a word of NOT_A_COLUMN.
const COLUMN_LINE = /^[ \t]+(`[^`]*`|"[^"]*"|\w+)[ \t]/;
const isQuoted = (identifier) => identifier[0] === '`' || identifier[0] === '"';
const NOT_A_COLUMN = new Set(['primary', 'key', 'unique', 'index', 'constraint', 'fulltext', 'spatial', 'foreign', 'check', 'period']);
const CREATE_END = /^[ \t]*\)/;
// MySQL's own limit of columns in one table; a CREATE TABLE past it is no table, and reading it
// further would keep a dump's worth of names.
const COLUMNS_LIMIT = 4096;
// Tables whose columns are remembered; a table after these has WordPress's order.
const TABLES_LIMIT = 1024;

// A table's name as one key: without quotes, in lower case (MySQL compares them so on the file
// systems dumps come from), and with its database in front when the statement names one, so that a
// table of another database is kept apart.
export const tableKeyOf = (database, table) => {
  const bare = table.replace(IDENTIFIER_QUOTES, '').toLowerCase();
  return database === undefined ? bare : `${database.replace(IDENTIFIER_QUOTES, '').toLowerCase()}.${bare}`;
};

// Which fields of a row are the name and the value, from the columns in their order. Without both
// columns it is not the options table's shape.
export const columnsOf = (columns) => {
  const names = columns.map((column) => column.trim().replace(IDENTIFIER_QUOTES, '').toLowerCase());
  const name = names.indexOf('option_name');
  const value = names.indexOf('option_value');
  return name < 0 || value < 0 ? null : { name, value };
};

// The columns of the options tables the dump creates, one per line of its CREATE TABLE, as every
// dumper writes it (SHOW CREATE TABLE's layout). The first CREATE TABLE of a name stands until a
// DROP TABLE of it, as on the server, where a second one fails or, with IF NOT EXISTS, does
// nothing. A table the dump does not create has WordPress's order. readLine() returns 'skip' for a
// line of the CREATE TABLE, and null for a line that is none (a CREATE TABLE never closed): its
// reading then ends, and the line is read as any other.
export const createTableShapes = () => {
  const shapes = new Map();
  let reading = null;
  return {
    isReading: () => reading !== null,
    start(table) {
      if (shapes.has(table) || shapes.size >= TABLES_LIMIT) return;
      reading = { table, columns: [] };
    },
    drop(table) {
      shapes.delete(table);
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
      if (reading.columns.length > COLUMNS_LIMIT) reading = null;
      return 'skip';
    },
    columnsOf: (table) => (shapes.has(table) ? shapes.get(table) : DEFAULT_COLUMNS),
  };
};
