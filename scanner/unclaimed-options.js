// SPDX-License-Identifier: GPL-3.0-or-later
//
// Options that hold a long base64 value and whose name no text file of the copy mentions. A
// plugin names its options in its code, and when it builds the full name at run time it mostly
// starts from a fixed prefix of NAME_KEY_LENGTH characters or more, so the start of an honest
// option's name nearly always stands in some file of the copy (docs/rules.md names the
// exceptions); an option holding kilobytes of base64 that nothing in the copy names is read, if at
// all, by code that is not in the copy's files. option-rows.js finds the options in the dump; this module looks
// for their names in the copy's files. How often honest sites hold such options, and how the rule
// is gone around, is in docs/rules.md, "An option nobody names". Worker side only.

import { isReadable, streamWholeFile } from './entries.js';

// Every prefix longer than this contains it, so a name is claimed when this much of its start
// stands in a file (the whole name when it is shorter).
export const NAME_KEY_LENGTH = 8;
// Keys kept for the lookup; rows whose key comes after these are counted as unclaimed without one.
export const CANDIDATES_LIMIT = 1024;
// The search reads the copy's text files, whose content an attacker chooses: text that starts a
// key at every character costs a set lookup each time. Past this the keys not found yet are
// reported as not looked for to the end, as the other long reads of the scan are bounded (the
// tails of media files and the nested archives get as long).
export const CLAIM_SEARCH_TIME_MS = 60_000;

// The copy's files a name may stand in.
export const CLAIM_EXTENSIONS = ['.php', '.js', '.json', '.inc', '.module', '.html', '.txt', '.xml', '.yml', '.yaml'];
export const CLAIM_FILE_LIMIT_BYTES = 8 * 1024 * 1024;

export const keyOf = (name) => name.slice(0, NAME_KEY_LENGTH);

// Whether the copy holds code that could name an option: a PHP file of a plugin, a theme, a
// mu-plugin or WordPress itself. A backup of the database alone carries other files beside the
// dump (WPvivid's wpvivid_package_info.json, BackWPup's manifest, Duplicator's own installer in
// dup-installer/, whose classes include a Plugins folder), and an upload folder's guard index.php or
// a wp-config.php names no option. A plugins, themes or mu-plugins folder counts inside wp-content.
const CONTENT_FOLDERS = new Set(['plugins', 'themes', 'mu-plugins']);
const CORE_FOLDERS = new Set(['wp-includes', 'wp-admin']);
export const holdsCode = (entries) => entries.some((entry) => {
  const lower = entry.name.toLowerCase().replaceAll('\\', '/');
  if (entry.isDirectory || !lower.endsWith('.php')) return false;
  const folders = lower.split('/').slice(0, -1);
  return folders.some((folder, at) => CORE_FOLDERS.has(folder) || (CONTENT_FOLDERS.has(folder) && folders[at - 1] === 'wp-content'));
});

// The keys among `keys` that stand in none of the copy's text files, and whether the search read
// every file (false when CLAIM_SEARCH_TIME_MS ran out first).
export const findUnclaimedKeys = async (container, keys) => {
  const search = createPieceSearch(keys);
  const deadline = performance.now() + CLAIM_SEARCH_TIME_MS;
  let isComplete = true;
  for (const entry of claimFiles(container.archive.entries)) {
    if (search.isDone()) break;
    if (performance.now() > deadline) {
      isComplete = false;
      break;
    }
    search.startFile();
    // A file that cannot be read whole has its own finding from the first-bytes or the code
    // check; what of it was read still counts.
    await streamWholeFile(container, entry, (piece) => {
      if (performance.now() <= deadline) search.feed(piece);
    });
  }
  return { unclaimed: keys.filter((key) => !search.found(key)), isComplete: isComplete && performance.now() <= deadline };
};

const claimFiles = function* claimFiles(entries) {
  for (const entry of entries) {
    if (entry.isDirectory || entry.isSymlink || !isReadable(entry) || entry.uncompressedSize > CLAIM_FILE_LIMIT_BYTES) continue;
    const lower = entry.name.toLowerCase();
    if (CLAIM_EXTENSIONS.some((extension) => lower.endsWith(extension))) yield entry;
  }
};

// The search over one file after another, each fed in pieces: the last NAME_KEY_LENGTH - 1
// characters of a piece are carried into the next, so a key cut in two is found, and nothing is
// carried from one file into the next. Text is one character per byte, as the dump is read
// (TextDecoder's "latin1" is windows-1252, which keeps no state between pieces). Exported for the
// test that cuts a file anywhere.
const SINGLE_BYTE = new TextDecoder('latin1');

export const createPieceSearch = (keys) => {
  const search = createKeySearch(new Set(keys));
  let carry = '';
  return {
    startFile() {
      carry = '';
    },
    feed(piece) {
      const text = carry + SINGLE_BYTE.decode(piece);
      search.scan(text);
      carry = text.slice(-(NAME_KEY_LENGTH - 1));
    },
    isDone: search.isDone,
    found: search.found,
  };
};

// Looks for a set of keys of up to NAME_KEY_LENGTH characters in text, all at once: one table
// lookup per character for each key length present, then a set lookup where the first two
// characters of some key stand (the first one, for keys of one character). An empty name has no
// key and stands nowhere.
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
// PAIRS. windows-1252 gives 27 of the bytes 0x80 to 0x9F characters past 255; their low byte stands
// for them, which only lets a few more places through to the exact comparison.
const PAIRS = 256 * 256;
const pairOf = (text, at, length) => ((text.charCodeAt(at) & 0xff) << 8) | (length > 1 ? text.charCodeAt(at + 1) & 0xff : 0);
