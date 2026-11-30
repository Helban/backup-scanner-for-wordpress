// SPDX-License-Identifier: GPL-3.0-or-later
//
// The names of the long options a copy's dumps hold (option-rows.js finds them), kept so that
// their number stays bounded however many dumps the copy has. Worker side only.

import { CANDIDATES_LIMIT, keyOf } from './unclaimed-options.js';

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

// The keys one dump holds, in the order it first holds them, with its rows per key and its own
// first name for a key where that differs from the book's. held() packs them for the rest of the
// scan: what a dump keeps grows with the rows it holds, each of which took a kilobyte to read, and
// many backups of one database keep no name of their own.
export const createDumpTally = (book) => {
  const positionOf = new Map();
  // Pairs of a key's index in the book and the dump's rows with it.
  const pairs = [];
  let ownExamples = null;
  return {
    count(index, name) {
      let position = positionOf.get(index);
      if (position === undefined) {
        position = pairs.length;
        positionOf.set(index, position);
        pairs.push(index, 0);
        if (name !== book.entry(index).example) (ownExamples ??= new Map()).set(index, name);
      }
      pairs[position + 1] += 1;
    },
    // One typed array and, only where some name differs from the book's, a map: the scan keeps one
    // of these per dump that holds such rows.
    held: () => (pairs.length === 0 ? null : { pairs: Uint32Array.from(pairs), examples: ownExamples }),
  };
};

// A dump's keys from what it held: each key, the dump's own first name with it, and its rows.
export const candidatesOf = (book, held) => {
  const candidates = [];
  if (held === null) return candidates;
  for (let position = 0; position < held.pairs.length; position += 2) {
    const index = held.pairs[position];
    candidates.push({ key: book.entry(index).key, example: held.examples?.get(index) ?? book.entry(index).example, rows: held.pairs[position + 1] });
  }
  return candidates;
};
