// SPDX-License-Identifier: GPL-3.0-or-later
//
// One options row read character by character, for option-rows.js: which field is the name,
// which the value, and the value's longest base64 run. Worker side only.

// A few kilobytes of base64: 1,024 letters decode to 768 bytes.
export const OPTION_RUN_LETTERS = 1024;
// wp_options.option_name is varchar(191).
const NAME_LIMIT = 191;
const BYTE_VALUES = 256;
const BASE64_LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const IS_BASE64_LETTER = new Uint8Array(BYTE_VALUES);
for (const letter of BASE64_LETTERS) IS_BASE64_LETTER[letter.charCodeAt(0)] = 1;
// mysqldump's escapes inside a quoted value; any other escaped character stands for itself.
const SQL_ESCAPES = new Map([['n', '\n'], ['r', '\r'], ['t', '\t'], ['0', '\0'], ['Z', '\x1a'], ['b', '\b']]);
const HEX_DIGITS = '0123456789abcdef';
// A byte as the dump and the copy's files are read: TextDecoder's "latin1" is windows-1252, whose
// bytes 0x80 to 0x9F are not U+0080 to U+009F.
const CHARACTER_OF_BYTE = Array.from(new TextDecoder('latin1').decode(Uint8Array.from({ length: BYTE_VALUES }, (_, byte) => byte)));
const BINARY_INTRODUCER = '_binary';
const isBlank = (character) => character === ' ' || character === '\t';

// The rows of one line, character by character: strings in single or double quotes, SQL escapes,
// a doubled quote, hex literals (0x..., how dumpers write a binary column), fields, brackets inside
// a field, and tuples. `onCandidate(name)` is called for a row whose value holds a long enough run.
export const createRowLexer = (onCandidate) => {
  let columns = null;
  let depth = 0;
  let field = 0;
  let quote = '';
  let isEscaped = false;
  let isQuoteAfter = false;
  let isEnded = false;
  let name = '';
  const valueRun = createRunCounter();
  const hex = createHexReader((character) => take(character));

  const endRow = () => {
    if (depth > 0 && valueRun.longest() >= OPTION_RUN_LETTERS) onCandidate(name);
    depth = 0;
    quote = '';
    isEscaped = false;
    isQuoteAfter = false;
    field = 0;
    name = '';
    valueRun.reset();
    hex.reset();
  };

  const take = (character) => {
    if (field === columns.name && name.length < NAME_LIMIT) name += character;
    else if (field === columns.value) valueRun.take(character);
  };

  const readOutside = (character) => {
    if (depth === 0) {
      // After the ";" that ends the statement, the rest of the line is no row of it.
      if (isEnded) return;
      if (character === '(') {
        depth = 1;
        hex.startField();
      } else if (character === ';') {
        isEnded = true;
      }
      return;
    }
    if (depth === 1 && hex.read(character)) return;
    if (character === '\'' || character === '"') {
      quote = character;
    } else if (character === '(') {
      depth += 1;
    } else if (character === ',' && depth === 1) {
      field += 1;
      hex.startField();
    } else if (character === ')' && depth === 1) {
      endRow();
    } else if (character === ')') {
      depth -= 1;
    }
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

// A field written as 0x and pairs of hex digits, each pair one byte of the value, handed to
// `onByte` as one character. Blanks may stand before it (phpMyAdmin, UpdraftPlus and BackWPup
// write ", 0x"), and so may the _binary introducer (HeidiSQL). Anything else at the field's start
// leaves the field to the lexer.
const createHexReader = (onByte) => {
  let state = 'none';
  let high = -1;
  let introduced = 0;
  const readDigit = (character) => {
    const digit = HEX_DIGITS.indexOf(character.toLowerCase());
    if (digit < 0) {
      state = 'none';
      return false;
    }
    if (high < 0) {
      high = digit;
    } else {
      onByte(CHARACTER_OF_BYTE[high * 16 + digit]);
      high = -1;
    }
    return true;
  };
  const readIntroducer = (character) => {
    if (introduced < BINARY_INTRODUCER.length && character.toLowerCase() === BINARY_INTRODUCER[introduced]) {
      introduced += 1;
      return true;
    }
    state = introduced === BINARY_INTRODUCER.length && isBlank(character) ? 'start' : 'none';
    return false;
  };
  return {
    // A field starts afresh: half a byte of an odd hex literal before it is no part of it.
    startField() {
      state = 'start';
      high = -1;
    },
    reset() {
      state = 'none';
      high = -1;
    },
    // Whether the character belonged to a hex literal.
    read(character) {
      if (state === 'digits') return readDigit(character);
      if (state === 'introducer') return readIntroducer(character);
      if (state === 'start' && isBlank(character)) return false;
      if (state === 'start' && character === '_') {
        state = 'introducer';
        introduced = 1;
        return true;
      }
      const isNext = (state === 'start' && character === '0') || (state === 'zero' && character === 'x');
      state = isNext ? (state === 'start' ? 'zero' : 'digits') : 'none';
      return isNext;
    },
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
