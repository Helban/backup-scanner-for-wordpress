// SPDX-License-Identifier: GPL-3.0-or-later
//
// Where the zlib trials of a scan stopped, and how the next pass over the same file picks them up
// there. The copy's budget of trial unpackings (database.js) runs out only on a copy built with
// more candidates than the budget; the page can then scan the file again, and the trials resume at
// the first candidate the last pass did not try, with a fresh budget from there.
//
// A candidate is placed by its dump, the index among the copy's dumps in archive order (the same in
// every pass over one file), and the offset of its first letter in that dump as unpacked. Before the
// resume point every candidate was tried already: those that named zlib data are tried again, once
// each, so their findings are in the new report too, and the rest are left alone. The bytes are read
// from the start in every pass, since a packed dump cannot be entered in the middle. Worker side only.

// The places of findings a pass hands to the next. Each dump names zlib data at most once, so this
// many is a copy of more dumps than any backup plugin writes; such a copy is not offered a resume.
export const MAX_REPLAYS = 300;

export const TRY = 'try';
export const REPLAY = 'replay';
export const SKIP = 'skip';

// `resume` is what readTrialResume returned for the previous pass, or null for a first pass.
// `dump` is set by the caller to the index of the dump being read.
export const createTrialBudget = (resume = null) => ({
  spent: 0,
  dump: 0,
  resumeAt: resume?.at ?? null,
  replays: new Set((resume?.hits ?? []).map(placeKey)),
  hits: [],
  untried: null,
});

export const planTrial = (budget, offset) => {
  const place = { dump: budget.dump, offset };
  if (budget.resumeAt === null || !isBefore(place, budget.resumeAt)) return TRY;
  return budget.replays.has(placeKey(place)) ? REPLAY : SKIP;
};

export const noteNamed = (budget, offset) => {
  budget.hits.push({ dump: budget.dump, offset });
};

export const noteUntried = (budget, offset) => {
  budget.untried ??= { dump: budget.dump, offset };
};

// What the page keeps for the next pass: where the trials stopped (null when they did not, or when
// the findings to replay are too many to send) and where they named zlib data.
export const trialOutcome = (budget) => {
  if (budget.hits.length > MAX_REPLAYS) return { untried: null, hits: [] };
  return { untried: budget.untried, hits: budget.hits };
};

// The page sends back what trialOutcome gave it. The worker reads the visitor's file and nothing
// else it is sent is trusted either: anything but that shape starts a first pass.
export const readTrialResume = (raw) => {
  if (raw === null || typeof raw !== 'object' || !isPlace(raw.at)) return null;
  if (!Array.isArray(raw.hits) || raw.hits.length > MAX_REPLAYS || !raw.hits.every(isPlace)) return null;
  return { at: { dump: raw.at.dump, offset: raw.at.offset }, hits: raw.hits.map(({ dump, offset }) => ({ dump, offset })) };
};

const isPlace = (place) => (
  place !== null && typeof place === 'object' && Number.isSafeInteger(place.dump) && place.dump >= 0
  && Number.isSafeInteger(place.offset) && place.offset >= 0
);

const isBefore = (place, other) => place.dump < other.dump || (place.dump === other.dump && place.offset < other.offset);

const placeKey = ({ dump, offset }) => `${dump}:${offset}`;
