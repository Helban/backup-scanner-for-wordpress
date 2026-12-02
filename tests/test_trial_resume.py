"""A copy with more zlib candidates than the trial budget can be scanned again from the page, and
the trials of the new pass start at the first candidate the pass before did not try. Candidates
before that point are not tried again, except those that named zlib data, which come back once
each so the new report names them too."""
import zlib
from pathlib import Path

from playwright.sync_api import Page

import pytest

from conftest import PAGE_READY_TIMEOUT_MS, REPORT_HOOK, REPORT_OR_TIMEOUT, SCAN_TIMEOUT_MS
from samples import ZLIB_BAIT_ROW, ZLIB_BUDGET, ZLIB_WORDS, dump_kept_as_base64, site_with_database
from serve import ScannerServer, copy_site
from test_page_report import scan_in_polish
from zipcraft import Member

RESUME = '[data-scanner="summary"] .trials-resume'
NAMED = "db.encoded_compressed"
UNTRIED = "db.compressed_not_checked"
NOT_RESUMED = "db.trials_not_resumed"
REAL_STREAM = dump_kept_as_base64(zlib.compress(ZLIB_WORDS, 6))
# The real stream's letters start right behind this, in the dump.
REAL_ROW_START = b"(56,'sample_compressed','"


def resume_and_wait(page: Page) -> dict:
    page.evaluate(REPORT_HOOK)
    page.click(RESUME)
    return page.evaluate(REPORT_OR_TIMEOUT, SCAN_TIMEOUT_MS)


def params_of(report: dict, rule: str) -> list[dict]:
    return [finding["params"] for finding in report["findings"] if finding["rule"] == rule]


def offset_of_real_stream(dump: bytes) -> int:
    return dump.rindex(REAL_ROW_START) + len(REAL_ROW_START)


def test_the_next_pass_tries_the_stream_the_spent_budget_left_untried(scan, page):
    dump = ZLIB_BAIT_ROW * ZLIB_BUDGET + REAL_STREAM
    first = scan(site_with_database(dump)())
    [untried] = params_of(first, UNTRIED)
    assert untried["offset"] == offset_of_real_stream(dump)
    assert params_of(first, NAMED) == []
    offer = page.locator(RESUME).locator("xpath=..")
    assert f"The zlib trials stopped in database.sql, {untried['offset']:,} bytes into the dump." in offer.text_content()

    second = resume_and_wait(page)
    [named] = params_of(second, NAMED)
    assert named["offset"] == untried["offset"]
    assert params_of(second, UNTRIED) == []
    assert params_of(second, NOT_RESUMED) == []
    assert second["trialsResumedAt"] == {"path": "database.sql", "offset": untried["offset"]}
    assert any("resumed the zlib trials in database.sql" in line for line in second["summary"])
    assert "resumed the zlib trials in database.sql" in page.text_content('[data-scanner="log"]')
    assert page.locator(RESUME).count() == 0


def test_a_first_pass_has_nothing_to_resume(scan, page):
    report = scan(site_with_database(ZLIB_BAIT_ROW * (ZLIB_BUDGET - 1) + REAL_STREAM)())
    assert report["trialsResumedAt"] is None
    assert page.locator(RESUME).count() == 0


# The first dump names zlib data at once; the second spends the rest of the budget on decoys. The
# resumed pass gets the whole budget again, the trial that names the first dump's stream again
# included for free: exactly enough to reach the second dump's real stream.
FIRST_DUMP = REAL_STREAM
SECOND_DUMP = ZLIB_BAIT_ROW * (2 * ZLIB_BUDGET - 2) + REAL_STREAM


def test_a_stream_named_before_the_stop_is_named_again_without_spending_the_budget(scan, page):
    first = scan(site_with_database(FIRST_DUMP, Member("second.sql", SECOND_DUMP))())
    named_first = {finding["path"]: finding["params"] for finding in first["findings"] if finding["rule"] == NAMED}
    assert list(named_first) == ["database.sql"]
    assert [finding["path"] for finding in first["findings"] if finding["rule"] == UNTRIED] == ["second.sql"]

    second = resume_and_wait(page)
    named_second = {finding["path"]: finding["params"] for finding in second["findings"] if finding["rule"] == NAMED}
    assert named_second["database.sql"] == named_first["database.sql"]
    assert named_second["second.sql"]["offset"] == offset_of_real_stream(SECOND_DUMP)
    assert params_of(second, UNTRIED) == []


# The first dump spends the whole budget on decoys; the second holds a real stream whose letters
# start nearer to its own beginning than any decoy does in the first. A stop placed by its offset
# alone would send the next pass through the first dump's decoys again.
SHORT_ROW_STREAM = b"INSERT INTO t VALUES ('" + REAL_STREAM.split(b"'")[3] + b"');\n"


def test_the_stop_is_placed_in_its_own_dump(scan, page):
    first = scan(site_with_database(ZLIB_BAIT_ROW * ZLIB_BUDGET, Member("second.sql", SHORT_ROW_STREAM))())
    assert [finding["path"] for finding in first["findings"] if finding["rule"] == UNTRIED] == ["second.sql"]
    assert "stopped in second.sql," in page.locator(RESUME).locator("xpath=..").text_content()
    second = resume_and_wait(page)
    assert [finding["path"] for finding in second["findings"] if finding["rule"] == NAMED] == ["second.sql"]


PLAN_BEFORE_THE_STOP = """async () => {
  const { createTrialBudget, planTrial } = await import('/scanner/trial-resume.js');
  const budget = createTrialBudget({ at: { dump: 1, offset: 500 }, before: 4, hits: [{ dump: 0, offset: 70 }] });
  const plans = {};
  for (const [dump, offset] of [[0, 70], [0, 71], [1, 70], [1, 499], [1, 500], [2, 0]]) {
    budget.dump = dump;
    plans[`${dump}:${offset}`] = planTrial(budget, offset);
  }
  return plans;
}"""


def test_candidates_before_the_stop_are_left_alone_unless_they_named_zlib_data(page, site_url):
    """Trying them again would give the same answers at the cost the budget is there to bound."""
    page.goto(site_url)
    assert page.evaluate(PLAN_BEFORE_THE_STOP) == {
        "0:70": "replay", "0:71": "skip", "1:70": "skip", "1:499": "skip", "1:500": "try", "2:0": "try",
    }


def test_every_pass_starts_where_the_one_before_stopped(scan, page):
    dump = ZLIB_BAIT_ROW * (2 * ZLIB_BUDGET + 1) + REAL_STREAM
    offsets = [params_of(scan(site_with_database(dump)()), UNTRIED)[0]["offset"]]
    second = resume_and_wait(page)
    offsets.append(params_of(second, UNTRIED)[0]["offset"])
    third = resume_and_wait(page)
    # Many runs follow the stop in both resumed passes; only the first of them is the stop.
    assert params_of(second, NOT_RESUMED) == params_of(third, NOT_RESUMED) == []
    bait = len(ZLIB_BAIT_ROW)
    assert offsets[1] - offsets[0] == ZLIB_BUDGET * bait
    [named] = params_of(third, NAMED)
    assert named["offset"] == offset_of_real_stream(dump)
    assert third["trialsResumedAt"]["offset"] == offsets[1]


def test_a_dump_dropped_alone_resumes_too(scan, page):
    dump = ZLIB_BAIT_ROW * ZLIB_BUDGET + REAL_STREAM
    scan(dump, name="database.sql")
    second = resume_and_wait(page)
    assert [params["offset"] for params in params_of(second, NAMED)] == [offset_of_real_stream(dump)]


def test_the_polish_page_offers_the_next_pass_in_polish(page, site_url, tmp_path: Path):
    archive = tmp_path / "backup.zip"
    archive.write_bytes(site_with_database(ZLIB_BAIT_ROW * ZLIB_BUDGET + REAL_STREAM)())
    scan_in_polish(page, site_url, archive)
    assert page.locator(RESUME).text_content() == "Wznów próby zlib"
    assert "Próby zlib zatrzymały się w database.sql" in page.locator(RESUME).locator("xpath=..").text_content()
    second = resume_and_wait(page)
    place = f"{offset_of_real_stream(ZLIB_BAIT_ROW * ZLIB_BUDGET + REAL_STREAM):,}".replace(",", " ")
    assert any(f"wznowił próby zlib w database.sql, {place} B od początku zrzutu" in line for line in second["summary"])


def test_a_copy_with_more_named_dumps_than_can_be_sent_is_scanned_but_not_resumed(scan, page):
    """Each dump names zlib data once, so 301 such dumps are a copy built against the page; the
    places it would hand back do not fit the message, and the scan must still end normally."""
    named_dumps = [Member(f"named-{index}.sql", REAL_STREAM) for index in range(301)]
    report = scan(site_with_database(REAL_STREAM, *named_dumps, Member("spent.sql", ZLIB_BAIT_ROW * ZLIB_BUDGET))())
    assert report["completed"]
    assert [finding["path"] for finding in report["findings"] if finding["rule"] == UNTRIED] == ["spent.sql"]
    assert page.locator(RESUME).count() == 0


READ_RESUME = """async (raw) => (await import('/scanner/trial-resume.js')).readTrialResume(raw)"""


def test_the_worker_reads_only_a_resume_of_the_shape_it_sent(page, site_url):
    """Anything else starts a first pass: the worker trusts nothing it is sent but the file."""
    page.goto(site_url)
    good = {"at": {"dump": 1, "offset": 40}, "before": 3, "hits": [{"dump": 0, "offset": 7}]}
    assert page.evaluate(READ_RESUME, {**good, "extra": "dropped"}) == good
    at = {"dump": 0, "offset": 0}
    for bad in (
        None, "text", {"hits": [], "before": 0}, {"at": {"dump": -1, "offset": 0}, "before": 0, "hits": []},
        {"at": {"dump": 0, "offset": 1.5}, "before": 0, "hits": []}, {"at": at, "before": 0, "hits": "no"},
        {"at": at, "before": 0, "hits": [{"dump": 0}]}, {"at": at, "hits": []}, {"at": at, "before": -1, "hits": []},
        {"at": at, "before": 0, "hits": [{"dump": 0, "offset": 0}] * 301},
    ):
        assert page.evaluate(READ_RESUME, bad) is None, bad


PARSE_TRIALS = """async (events) => {
  const { parseWorkerEvent } = await import('/scanner/protocol.js');
  return events.map((event) => {
    try {
      parseWorkerEvent(event);
      return 'read';
    } catch (error) {
      return error.name;
    }
  });
}"""


def test_the_page_reads_only_a_trials_message_of_its_shape(page, site_url):
    page.goto(site_url)
    good = {"type": "trials", "path": "database.sql", "untried": {"dump": 0, "offset": 9}, "before": 2, "hits": []}
    bad = [
        {**good, "hits": [{"dump": 0, "offset": 1}] * 301},
        {**good, "untried": {"dump": 0, "offset": -1}},
        {**good, "untried": {"dump": "0", "offset": 9}},
        {**good, "hits": [{"dump": 0}]},
        {**good, "before": None},
        {**good, "path": 7},
    ]
    assert page.evaluate(PARSE_TRIALS, [good, {**good, "untried": None}, *bad]) == ["read", "read"] + ["ProtocolError"] * len(bad)


def test_a_double_click_starts_one_pass(scan, page):
    """A second click on the button must not start the pass again and end the first one half done."""
    scan(site_with_database(ZLIB_BAIT_ROW * ZLIB_BUDGET + REAL_STREAM)())
    page.evaluate("""() => {
      window.reports = [];
      document.querySelector('[data-scanner="root"]').addEventListener('scanner:report', (event) => window.reports.push(event.detail));
      const button = document.querySelector('.trials-resume');
      button.click();
      button.click();
    }""")
    page.wait_for_function("() => window.reports.length > 0", timeout=SCAN_TIMEOUT_MS)
    page.wait_for_timeout(500)
    assert [report["completed"] for report in page.evaluate("() => window.reports")] == [True]


def test_the_dump_name_in_the_offer_passes_the_display_sanitizer(scan, page):
    scan(site_with_database(ZLIB_BAIT_ROW * ZLIB_BUDGET + REAL_STREAM, name="data‮base.sql")())
    offer = page.locator(RESUME).locator("xpath=..").text_content()
    assert "stopped in data" in offer and "‮" not in offer


# The page hands the worker a stop the file does not hold: one candidate more before it, a place a
# byte earlier (the right count, no candidate there), a dump the copy does not have. Each is what a
# file changed between passes looks like.
RESTART = "pass.restart(file, { at: untried, before, hits, path });"
MISPLACED_STOPS = {
    "one candidate more before the stop": "pass.restart(file, { at: untried, before: before + 1, hits, path });",
    "one candidate fewer before the stop": "pass.restart(file, { at: untried, before: before - 1, hits, path });",
    "the stop a byte earlier": "pass.restart(file, { at: { ...untried, offset: untried.offset - 1 }, before, hits, path });",
    "the stop in a dump the copy lacks": "pass.restart(file, { at: { ...untried, dump: untried.dump + 5 }, before, hits, path });",
}


def scan_on(page: Page, url: str, archive: Path) -> dict:
    page.goto(url)
    page.wait_for_selector('[data-scanner="root"][data-state="ready"]', timeout=PAGE_READY_TIMEOUT_MS)
    page.evaluate(REPORT_HOOK)
    page.set_input_files('[data-scanner="input"]', str(archive))
    return page.evaluate(REPORT_OR_TIMEOUT, SCAN_TIMEOUT_MS)


@pytest.mark.parametrize("misplaced", list(MISPLACED_STOPS))
def test_a_file_that_reads_differently_is_said_not_to_be_resumed(misplaced, page, tmp_path):
    """The failed pass spends its own budget too, so it has a stop it could wrongly hand on."""
    archive = tmp_path / "backup.zip"
    dump = ZLIB_BAIT_ROW * (2 * ZLIB_BUDGET) + REAL_STREAM
    archive.write_bytes(site_with_database(dump)())
    site = copy_site(tmp_path / "site", {"scanner/main.js": (RESTART, MISPLACED_STOPS[misplaced])})
    with ScannerServer(site) as server:
        scan_on(page, server.url, archive)
        second = resume_and_wait(page)
        offered = page.locator(RESUME).count()
        page.goto("about:blank")
    [failed] = [finding for finding in second["findings"] if finding["rule"] == NOT_RESUMED]
    assert failed["severity"] == "not_checked"
    expected_path = "" if misplaced == "the stop in a dump the copy lacks" else "database.sql"
    assert failed["path"] == expected_path
    # A pass after a failed resume would match this one's places and forget what was skipped.
    assert offered == 0
    assert not any("resumed the zlib trials" in line for line in second["summary"])


KEEP_TRIALS = "trials = { ...event, path: displayText(event.path, REPORT_TEXT_LIMIT) };"


def test_the_count_before_the_stop_runs_across_the_dumps(page, tmp_path):
    """Ten decoys in the first dump, the rest of the budget in the second: the stop has all 1,024
    tried runs before it, so a dump read differently anywhere before the stop changes the count."""
    archive = tmp_path / "backup.zip"
    archive.write_bytes(site_with_database(ZLIB_BAIT_ROW * 10, Member("second.sql", ZLIB_BAIT_ROW * (ZLIB_BUDGET + 10) + REAL_STREAM))())
    site = copy_site(tmp_path / "site", {"scanner/main.js": (KEEP_TRIALS, f"{KEEP_TRIALS} window.lastTrials = trials;")})
    with ScannerServer(site) as server:
        scan_on(page, server.url, archive)
        trials = page.evaluate("() => window.lastTrials")
        second = resume_and_wait(page)
        page.goto("about:blank")
    assert (trials["path"], trials["before"]) == ("second.sql", ZLIB_BUDGET)
    assert params_of(second, NOT_RESUMED) == []


def test_a_pass_that_ends_before_its_report_offers_no_next(page, tmp_path):
    """A pass that failed after the dumps were read is not complete, and offers nothing to resume."""
    archive = tmp_path / "backup.zip"
    archive.write_bytes(site_with_database(ZLIB_BAIT_ROW * ZLIB_BUDGET + REAL_STREAM)())
    hosts_line = "  // Scripts and redirects to these hosts are not reported"
    site = copy_site(tmp_path / "site", {"scanner/engine.js": (hosts_line, f"  throw new Error('after the dumps');\n{hosts_line}")})
    with ScannerServer(site) as server:
        report = scan_on(page, server.url, archive)
        offered = page.locator(RESUME).count()
        page.goto("about:blank")
    assert not report["completed"]
    assert offered == 0
