# AI_REVIEW.md

What an AI assistant was used for in this project, what was changed after
review, and which bugs the review caught.

## Which assistant, and on what

An AI coding assistant (a Claude-based assistant inside the editor) was used to
draft code and documentation for TriageKit. It was given the project brief, the
course dataset and the hand-written expected outputs, and nothing else: no
credentials, no real logs, no customer data, no screenshots of anything private.
Every prompt below used only the synthetic lab data in `data/`.

## What it was asked to do

1. Propose a module split for the sixteen functional requirements, with one job
   per module and constants in one place.
2. Write the readers for the SSH log, the CSV export, the JSON alerts and the
   JSON Lines alerts, returning values instead of printing.
3. Write the failed-login analysis: per-IP counts, distinct usernames, a
   threshold flag worded as a lead, a pattern hint, and whether a success
   followed.
4. Write the IOC extractor: refang, validate with `ipaddress`, drop duplicates,
   never cut a SHA-256 into an MD5, filter file names that look like domains.
5. Write the enrichment with a cache, pacing, a timeout, a bounded retry that
   honours `Retry-After`, and an offline mode that needs no key.
6. Write the report writer with fixed columns, a status column, `N/A` for
   missing data and formula-injection protection.
7. Write the pytest suite, including a whole-file comparison and an
   expected-error test.
8. Draft the README from the real run output.

## How the output was reviewed

* Every function was read before it was used, and each module has a docstring
  that states its contract.
* Each piece was run against the files in `expected/` that were written by hand
  before the code existed. When they disagreed, the code was fixed. Two of the
  fixes below came from exactly that.
* `python -m pytest -v` was run after every change. 52 tests pass offline with
  no API key in the environment.
* The pipeline was run twice in a row to prove the second run produces the same
  `report.csv` (the cache is used the second time: 7 cache hits, identical
  output).
* One number was cross-checked outside the toolkit with `grep`, `awk`,
  `sort` and `uniq` (section 9 of the README). The total and the three per-IP
  counts match.
* The source was searched for `subprocess`, `os.system` and any `block_`,
  `isolate_`, `disable_` or `delete_` function. None exist, and a test enforces
  it.

## Bugs the review caught

These are real defects in the first drafts, kept here because they are the
useful part of the record.

**1. Domain regex accepted file names.** The first domain pattern matched
`invoice.pdf` and `powershell.exe` and put them in the report as domains. The
whole-file comparison against `expected/expected_iocs_mixed_log.txt` failed on
exactly those two lines. Fixed by adding `IGNORED_DOMAIN_EXTENSIONS` in
`config.py` and rejecting a candidate whose last label is on that list, with the
rejection written to the audit log as `file name, not a domain`.

**2. A SHA-256 also produced an MD5 and a SHA-1.** Searching for 32, 40 and 64
hex characters independently returns the same long hash three times, cut into
pieces. Fixed by matching the longest form first and recording the character
spans, so a shorter match that overlaps a longer one is skipped. The test
`test_sha256_is_not_cut_into_a_md5_or_sha1` holds that behaviour.

**3. Every lab address would have been skipped as "private".** The obvious
public-address check is `ipaddress.ip_address(ip).is_private`, which is `True`
for the RFC 5737 documentation blocks. With that check the enrichment column
would have been empty for the whole sample. Fixed by treating the three
documentation blocks as the documented lab exception, in
`DOCUMENTATION_RANGES`, with a comment saying why.

**4. The per-IP table had a header row the expected file does not have.** The
whole-file comparison against `expected/expected_triage.txt` failed on line 1.
The expected file is the hand-written artefact, so the code changed: the header
became an opt-in argument and the column order moved into the docstring and the
README.

**5. Retry waits and pacing waits looked the same in the test.** The first
enrichment test asserted on a list of sleeps that also contained the pacing
delay, so it could not tell whether `Retry-After` had been honoured. Fixed by
filtering the pacing sleeps in the assertions and asserting on the wait values
alone.

## What was rewritten or rejected

* A first draft of the enricher wrote a `(from cache)` suffix into the report
  note. That made the report different on the second run, which breaks the
  whole-file comparison. Cache use is now counted in the run summary and the
  audit log, and the note is left as first written.
* A first draft called `requests` at import time in `triagekit.py`. It now lives
  inside `enrich.py` and is imported only when a live lookup is actually made,
  so the tests and the offline mode need no network stack at all.
* A draft of the recommendations step was going to include the raw address. It
  writes the defanged address instead, like the report.
* A suggestion to add a `--fix` flag that would "apply" the recommendations was
  rejected: it would put a high-impact action in the toolkit.

## What the assistant did not do

* It did not run a live enrichment call. Every enrichment result in this
  repository comes from `data/lab_intel.json` or from a fake response object in
  the tests.
* It did not create, store or read an API key.
* It did not choose the sample data or the expected values by running the code
  first: `expected/` was written from the data by hand.

## Review record

| Item | Value |
| --- | --- |
| Assistant used | Yes, a Claude-based coding assistant in the editor |
| Data given to it | Synthetic course dataset and the brief only |
| Secrets given to it | None |
| Files reviewed | All nine modules, seven test files, README, this file |
| Verification method | Hand-written expected files, 52 offline tests, two consecutive runs, one `grep`/`awk` cross-check |
| Defects found in review | 5, listed above |
| Test suite state at review | 52 passed |
