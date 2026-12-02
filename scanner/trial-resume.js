// SPDX-License-Identifier: GPL-3.0-or-later
//
// Where the zlib trials of a scan stopped, and how the next pass over the same file picks them up
// there. The copy's budget of trial unpackings (database.js) runs out only on a copy built with
// more candidates than the budget; the page can then scan the file again, and the trials resume at
// the first candidate the last pass did not try, with a fresh budget from there.
//
// A candidate is placed by its dump, the index among the copy's dumps in archive order, and the
// offset of its first letter in that dump as unpacked. Before the resume point every candidate was
// tried already: those that named zlib data are tried again, once each, so their findings are in the
// new report too, and the rest are left alone. The bytes are read from the start in every pass, since
// a packed dump cannot be entered in the middle. Worker side only.
//
// The places hold only while the file reads the same way: a file changed between passes, or a dump
// that breaks where its stream is cut into pieces, can move them. So a pass also hands on how many
// candidates it met before the stop, and the next one checks that it meets the same number and then
// a candidate exactly at the stop; when it does not, the resume is reported as failed.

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
  expectedBefore: resume?.before ?? 0,
  replays: new Set((resume?.hits ?? []).map(placeKey)),
  // Candidates met so far in this pass, tried or not.
  met: 0,
  isStopReached: false,
  isStopMatched: false,
  hits: [],
  untried: null,
  untriedBefore: 0,
});

// Counts a candidate met at `offset` of the current dump and, for the first one at or past the stop
// of a resumed pass, checks it is the stop with the same count before it. Call before planTrial.
export const meetCandidate = (budget, offset) => {
  const place = { dump: budget.dump, offset };
  budget.met += 1;
  if (budget.resumeAt === null || budget.isStopReached || isBefore(place, budget.resumeAt)) return;
  budget.isStopReached = true;
  budget.isStopMatched = placeKey(place) === placeKey(budget.resumeAt) && budget.met - 1 === budget.expectedBefore;
};

export const planTrial = (budget, offset) => {
  const place = { dump: budget.dump, offset };
  if (budget.resumeAt === null || !isBefore(place, budget.resumeAt)) return TRY;
  return budget.replays.has(placeKey(place)) ? REPLAY : SKIP;
};

export const noteNamed = (budget, offset) => {
  budget.hits.push({ dump: budget.dump, offset });
};

// Called for the candidate meetCandidate counted last.
export const noteUntried = (budget, offset) => {
  if (budget.untried !== null) return;
  budget.untried = { dump: budget.dump, offset };
  budget.untriedBefore = budget.met - 1;
};

// A resumed pass that did not meet the candidates of the pass before up to the stop, and the stop.
export const resumeFailed = (budget) => budget.resumeAt !== null && !budget.isStopMatched;

// What the page keeps for the next pass: where the trials stopped (null when they did not, when the
// findings to replay are too many to send, or when this pass failed to resume, since a pass after
// it would match this pass's places and forget the runs skipped on trust), how many candidates came
// before that, and where they named zlib data.
export const trialOutcome = (budget) => {
  if (budget.hits.length > MAX_REPLAYS || resumeFailed(budget)) return { untried: null, before: 0, hits: [] };
  return { untried: budget.untried, before: budget.untriedBefore, hits: budget.hits };
};

// The page sends back what trialOutcome gave it. The worker reads the visitor's file and nothing
// else it is sent is trusted either: anything but that shape starts a first pass.
export const readTrialResume = (raw) => {
  if (raw === null || typeof raw !== 'object' || !isPlace(raw.at) || !isCount(raw.before)) return null;
  if (!Array.isArray(raw.hits) || raw.hits.length > MAX_REPLAYS || !raw.hits.every(isPlace)) return null;
  return {
    at: { dump: raw.at.dump, offset: raw.at.offset },
    before: raw.before,
    hits: raw.hits.map(({ dump, offset }) => ({ dump, offset })),
  };
};

const isCount = (field) => Number.isSafeInteger(field) && field >= 0;

const isPlace = (place) => place !== null && typeof place === 'object' && isCount(place.dump) && isCount(place.offset);

const isBefore = (place, other) => place.dump < other.dump || (place.dump === other.dump && place.offset < other.offset);

const placeKey = ({ dump, offset }) => `${dump}:${offset}`;
