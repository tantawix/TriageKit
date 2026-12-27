# TriageKit

A tested Python toolkit for Tier 1 SOC triage. It reads the three things a shift
brings in (an SSH authentication log, a CSV sign-in export and JSON alerts, plus
free text from notes and reports), counts failed logins per source IP, extracts
and enriches IOCs, and writes a CSV report another analyst can open and trust.

It never hides a problem, never leaks a key and never takes a high-impact
action. Every block, disable or isolate appears only as a **recommendation that
needs analyst approval**.

```
read logs  ->  count + extract  ->  enrich  ->  write report  ->  recommend
SSH/CSV/JSON    logins, IOCs       cached API    status column     analyst decides
```

All data in this repository is synthetic and uses only the documentation IP
ranges from RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and
example domains. Nothing here comes from a real network.

---

## 1. Quick start (offline: no account, no key, no internet)

```bash
git clone https://github.com/<your-account>/triagekit.git
cd triagekit
python -m venv .venv
```

Activate the environment:

| Shell | Command |
| --- | --- |
| Windows PowerShell | `.venv\Scripts\Activate.ps1` |
| Windows cmd | `.venv\Scripts\activate.bat` |
| macOS / Linux | `source .venv/bin/activate` |

Then install and run:

```bash
python -m pip install -r requirements.txt
python triagekit.py run --input data --offline
python -m pytest -v
```

On macOS and Linux outside a virtual environment the interpreter is usually
`python3`, not `python`. Inside an activated environment `python` works on all
three systems.

The run above writes `report.csv`, `triage.csv`, `recommendations.txt` and
`audit_log.txt` into the current folder and prints a summary:

```
TriageKit run summary
---------------------
  input folder     : data
  mode             : offline
  SSH events       : 10 (9 failed)
  sign-in records  : 6 (0 bad rows kept out)
  alerts           : 7 (2 without an IP, shown as N/A)
  unique IOCs      : 12 (domain 2, ip 8, md5 1, sha256 1)
  enrichment       : ok 6, no_data 1, skipped_internal 1, not_enriched 4
  cache hits       : 0
  report rows      : 12 -> report.csv
  recommendations  : 2 -> recommendations.txt
  audit log        : audit_log.txt
  no action taken  : every recommendation needs analyst approval
```

Offline is the default mode, so a fresh clone works with no account and no key.

---

## 2. What is in the repository

```
triagekit.py         command line: run, triage, results
config.py            every tunable value: threshold, allowlist, limits, extensions
readers.py           one reader per format: SSH text, CSV, JSON, JSON Lines
analysis.py          failed logins per IP, distinct users, pattern hint, lead flag
iocs.py              refang, extract, validate, de-duplicate, defang
enrich.py            cache, pacing, timeout, bounded retry, offline lab intel
report.py            fixed CSV columns, status column, formula-injection guard
recommendations.py   recommendation lines with the allowlist applied
audit.py             audit log, one UTC timestamp per line
tests/               52 pytest tests, all offline
data/                synthetic inputs (SSH log, CSV, JSON, JSONL, free text, lab intel)
data/samples/        the two small sample files used by the whole-file tests
expected/            hand-written expected outputs, written before the code was run
report.csv           sample report produced from data/
triage.csv           per-IP failed-login table produced from data/
recommendations.txt  sample recommendations produced from data/
audit_log.txt        sample audit log produced from data/
AI_REVIEW.md         how the AI assistant was used and how its output was reviewed
```

---

## 3. Commands

### `run` reads a folder or a single file

```bash
python triagekit.py run --input data --offline
```

Input files are recognised by name. The rule is deliberate and documented:

| Pattern | Treated as |
| --- | --- |
| `*.log` | SSH authentication log, and scanned for IOCs |
| `*.csv` | sign-in export |
| `*.jsonl` | JSON Lines alerts |
| `alerts*.json` | JSON array of alerts |
| `*.txt` | free text scanned for IOCs |
| anything else | skipped, and listed in the audit log as `input_skipped` |

Options:

| Option | Meaning |
| --- | --- |
| `--input PATH` | file or folder to read (required) |
| `--outdir PATH` | where the four output files go (default: current folder) |
| `--offline` | use the local lab intel file (this is the default) |
| `--live` | call the threat-intelligence API; needs the key in the environment |
| `--lab-intel PATH` | offline intel file (default `data/lab_intel.json`) |
| `--frozen-time` | fix the enrichment check time so the sample report is reproducible |

### `triage` prints the per-IP table for one CSV sign-in export

```bash
python triagekit.py triage --input data/samples/signins_sample.csv
```

```
198.51.100.20,5,5,possible password spraying
192.0.2.33,4,1,possible brute force
10.0.0.53,3,3,possible password spraying
203.0.113.9,0,0,no pattern
```

The output has no header row on purpose, so it can be compared byte for byte
with `expected/expected_triage.txt`. The column order is
`ip,failed,distinct_users,pattern`. Add `--out FILE` to write it to a file.

### `results` turns a saved enrichment file into the same report

```bash
python triagekit.py results --input data/results.json --report report_from_results.csv
```

`data/results.json` is a deliberately messy saved result set: a score stored as
text, a score of `unknown` because the provider rate limited the call, a missing
score, and a cell that starts with `=`. All four records keep a row; the three
problem records get a status that says what was wrong.

---

## 4. The report columns

`report.csv` has 17 columns in a fixed order. The order never changes between
runs, so two reports can be diffed.

| Column | Meaning |
| --- | --- |
| `ioc` | the indicator, **defanged** (`203[.]0[.]113[.]45`). Hashes contain no dots and are written unchanged. |
| `ioc_type` | `ip`, `domain`, `md5`, `sha1` or `sha256` |
| `status` | what happened to this row (see the table below) |
| `source` | who answered the lookup: `lab_intel_file` offline, `AbuseIPDB` live |
| `score` | the confidence score the source returned, or `N/A` |
| `report_count` | how many reports the source holds, or `N/A` |
| `country` | country code from the source, or `N/A` |
| `usage_type` | the source's usage classification, or `N/A` |
| `checked_at_utc` | when the lookup was made, in UTC |
| `ssh_failed_logins` | failed SSH logins from this address in the SSH log |
| `signin_failed_logins` | failed sign-ins from this address in the CSV export |
| `distinct_users` | how many different usernames failed from this address |
| `pattern` | `no pattern`, `many attempts, one user` or `few attempts per user, many users` |
| `success_after` | `yes` when a successful login from the same address followed a failure |
| `allowlisted` | `yes` when the address is on the allowlist and is never recommended for blocking |
| `first_seen` | the input file where the indicator first appeared |
| `note` | a short human note: what the source said, or why the row has no score |

The two login counts are kept apart on purpose. A single combined number would
hide which log a lead came from.

### The per-IP table (`triage.csv`)

`triage.csv` is the failed-login analysis on its own, one row per source
address, from the SSH log and the sign-in export side by side:

| Column | Meaning |
| --- | --- |
| `source` | `ssh` for the authentication log, `signin` for the CSV export |
| `ip` | the source address |
| `failed` | failed attempts from that address |
| `distinct_users` | how many different usernames were tried |
| `pattern` | `possible brute force`, `possible password spraying` or `no pattern` |
| `success_after` | `yes` when a successful login from the same address followed a failure |
| `lead` | `yes` when the count reaches `FAILED_LOGIN_THRESHOLD`. This is a flag for review, never a verdict. |

### Status values

| Status | Meaning |
| --- | --- |
| `ok` | the source answered and the fields above are real |
| `no_data` | the source answered but had no record for this address |
| `skipped_internal` | a private, loopback or link-local address: never sent to any provider |
| `not_enriched` | the indicator type is not enriched (domains and hashes); the row is still written |
| `incomplete` | the input record had no usable score (used by the `results` command) |
| `error_auth` | the provider rejected the key (HTTP 401 or 403); not retried |
| `error_rate_limited` | still HTTP 429 after the bounded retries |
| `error_timeout` | the request failed after the bounded retries |
| `error_http` | any other unexpected answer |

A row with any status other than `ok` is still a row. The number of data rows
always equals the number of unique IOCs found, and no record is dropped
silently.

---

## 5. Configuration lives in one place

Everything adjustable is in `config.py`, with a comment on each value.

| Constant | Default | What it controls |
| --- | --- | --- |
| `FAILED_LOGIN_THRESHOLD` | 3 | an IP at or above this count is a lead |
| `ATTEMPTS_PER_USER_BRUTE` | 3 | attempts per username that hint at a brute force |
| `ALLOWLIST` | `127.0.0.1`, `192.0.2.10`, `10.0.0.15` | never recommended for blocking; the analyst workstation and the lab proxy |
| `ENV_KEY_NAME` | `ABUSEIPDB_API_KEY` | the environment variable that holds the key |
| `REQUEST_TIMEOUT_SECONDS` | 10 | per-request timeout |
| `DELAY_BETWEEN_REQUESTS_SECONDS` | 1.5 | pacing between live requests |
| `MAX_RETRIES` | 3 | how many times a 429 or a timeout is retried, then it stops |
| `FALLBACK_WAIT_SECONDS` | 5 | wait used when a 429 has no `Retry-After` header |
| `SCORE_REVIEW_THRESHOLD` | 50 | a score at or above this gets a review recommendation |
| `IGNORED_DOMAIN_EXTENSIONS` | 60+ entries | file extensions that make a domain-shaped string a file name, not a domain |

### Ignored file extensions

`invoice.pdf` and `powershell.exe` have the shape of a domain, so the regex finds
them. They are rejected because their last label is on the ignored-extension
list in `config.py`: executable and archive types, document types, image and
media types, config and backup types, and source types. The full list is the
`IGNORED_DOMAIN_EXTENSIONS` constant, and every rejection is written to the
audit log with its reason.

---

## 6. Which addresses are sent to a provider

Only public IPv4 addresses leave the machine. Private (RFC 1918), loopback,
link-local, multicast, reserved and unspecified addresses are recorded as
`skipped_internal` and never sent.

The lab's data uses the RFC 5737 documentation blocks as its "public"
addresses. Python's `ipaddress` module reports those blocks as private, so a
plain public-address check would skip every lab IP and produce an empty
enrichment column. The three documentation blocks are therefore the one
documented exception, listed in `DOCUMENTATION_RANGES` in `config.py`.

Nothing else is transmitted. No username, hostname, log line or file content is
ever put in a request; the only parameters are the address and
`maxAgeInDays`.

---

## 7. Rate limits, retries and the cache

* **One lookup per unique address.** A repeated address is answered from the
  cache, in memory and in `enrichment_cache.json` (24 hour lifetime, gitignored).
  The run summary shows how many lookups were served from the cache.
* **Pacing.** Live requests are spaced by `DELAY_BETWEEN_REQUESTS_SECONDS`.
* **Timeout.** Every request carries a timeout, so a silent server cannot hang
  the run.
* **401 or 403** stops retrying immediately and records `error_auth` with a
  message that names the environment variable to check.
* **429** waits for the `Retry-After` value when the provider sends one, and
  `FALLBACK_WAIT_SECONDS` when it does not. It retries at most `MAX_RETRIES`
  times, then records `error_rate_limited` and moves on. There is no loop that
  can run forever.
* **5xx** is retried the same bounded way, then recorded as `error_http`.

---

## 8. Setting the API key without writing it anywhere

The key is read from the environment at run time and never stored, printed,
logged or written to the report. Only the last four characters are ever shown,
and only in the audit log line that confirms the key was loaded.

Windows PowerShell, for the current terminal session only:

```powershell
$env:ABUSEIPDB_API_KEY = 'your-key-here'
python triagekit.py run --input data --live
Remove-Item Env:\ABUSEIPDB_API_KEY
```

macOS or Linux, for the current terminal session only:

```bash
export ABUSEIPDB_API_KEY='your-key-here'
python triagekit.py run --input data --live
unset ABUSEIPDB_API_KEY
```

Do not put the key in a file inside the repository. `.env` and `*.key` are
gitignored as a second line of defence, not as permission to store it.

If the variable is missing in live mode the toolkit stops before reading
anything, prints the two commands above, and exits with code 2. Nothing is sent
and no report is written.

---

## 9. Validation

### The test suite

52 tests, all offline, no key needed. Run from the repository root:

```
$ python -m pytest -v
platform linux -- Python 3.10.12, pytest-9.2.0, pluggy-1.7.0
collected 52 items

tests/test_analysis.py::test_threshold_at_below_and_many_users PASSED    [  1%]
tests/test_analysis.py::test_pattern_labels_brute_force_and_spraying PASSED [  3%]
tests/test_analysis.py::test_success_after_is_only_true_when_it_follows_a_failure PASSED [  5%]
tests/test_analysis.py::test_output_wording_never_calls_an_address_malicious PASSED [  7%]
tests/test_analysis.py::test_triage_table_matches_the_documented_column_order PASSED [  9%]
tests/test_enrich.py::test_successful_live_response_keeps_only_the_fields_we_need PASSED [ 11%]
tests/test_enrich.py::test_cache_avoids_a_repeated_lookup PASSED         [ 13%]
tests/test_enrich.py::test_401_is_reported_clearly_and_not_retried PASSED [ 15%]
tests/test_enrich.py::test_429_waits_for_the_retry_after_value_then_succeeds PASSED [ 17%]
tests/test_enrich.py::test_429_without_retry_after_uses_the_fallback_and_gives_up PASSED [ 19%]
tests/test_enrich.py::test_internal_address_is_never_sent_to_the_provider PASSED [ 21%]
tests/test_enrich.py::test_offline_mode_reads_the_lab_intel_file PASSED  [ 23%]
tests/test_enrich.py::test_mask_key_shows_only_the_last_four_characters PASSED [ 25%]
tests/test_iocs.py::test_duplicates_removed_and_order_is_predictable PASSED [ 26%]
tests/test_iocs.py::test_invalid_address_is_rejected_not_extracted PASSED [ 28%]
tests/test_iocs.py::test_sha256_is_not_cut_into_a_md5_or_sha1 PASSED     [ 30%]
tests/test_iocs.py::test_defanged_ip_and_url_are_refanged PASSED         [ 32%]
tests/test_iocs.py::test_file_name_that_looks_like_a_domain_is_filtered PASSED [ 34%]
tests/test_iocs.py::test_empty_input_returns_empty_lists PASSED          [ 36%]
tests/test_iocs.py::test_whole_mixed_log_file_matches_the_hand_written_expected_file PASSED [ 38%]
tests/test_iocs.py::test_whole_auth_sample_file_matches_the_hand_written_expected_ips PASSED [ 40%]
tests/test_iocs.py::test_only_documentation_ranges_and_public_addresses_are_enrichable PASSED [ 42%]
tests/test_pipeline.py::test_full_run_matches_the_hand_written_expected_report PASSED [ 44%]
tests/test_pipeline.py::test_full_run_recommendations_match_the_expected_file PASSED [ 46%]
tests/test_pipeline.py::test_report_has_one_row_per_unique_ioc PASSED    [ 48%]
tests/test_pipeline.py::test_every_row_has_a_status_and_no_row_is_dropped PASSED [ 50%]
tests/test_pipeline.py::test_live_run_without_the_key_stops_with_a_clear_message PASSED [ 51%]
tests/test_pipeline.py::test_missing_input_file_stops_with_a_clear_message PASSED [ 53%]
tests/test_pipeline.py::test_audit_log_writes_a_utc_timestamp_on_every_line PASSED [ 55%]
tests/test_pipeline.py::test_results_command_keeps_bad_records_and_neutralises_a_formula PASSED [ 57%]
tests/test_pipeline.py::test_no_module_can_take_a_high_impact_action PASSED [ 59%]
tests/test_pipeline.py::test_only_the_enrichment_module_talks_to_the_network PASSED [ 61%]
tests/test_pipeline.py::test_ten_thousand_line_log_is_read_and_counted_in_a_few_seconds PASSED [ 63%]
tests/test_pipeline.py::test_gitignore_protects_secret_files PASSED      [ 65%]
tests/test_readers.py::test_ssh_log_reads_both_failed_password_formats PASSED [ 67%]
tests/test_readers.py::test_ssh_log_empty_file_returns_no_events PASSED  [ 69%]
tests/test_readers.py::test_ssh_log_missing_file_raises_clear_error PASSED [ 71%]
tests/test_readers.py::test_signin_csv_converts_a_number_stored_as_text PASSED [ 73%]
tests/test_readers.py::test_signin_csv_keeps_a_bad_row_instead_of_dropping_it PASSED [ 75%]
tests/test_readers.py::test_alerts_json_missing_ip_shows_na PASSED       [ 76%]
tests/test_readers.py::test_alerts_json_invalid_file_raises_clear_error PASSED [ 78%]
tests/test_readers.py::test_alerts_jsonl_reads_one_object_per_line PASSED [ 80%]
tests/test_recommendations.py::test_flagged_address_becomes_a_recommendation_that_needs_approval PASSED [ 82%]
tests/test_recommendations.py::test_allowlisted_address_is_skipped_visibly PASSED [ 84%]
tests/test_recommendations.py::test_internal_address_is_escalated_instead_of_blocked PASSED [ 86%]
tests/test_recommendations.py::test_high_score_without_a_login_lead_gets_a_review_line PASSED [ 88%]
tests/test_recommendations.py::test_quiet_run_says_so_instead_of_inventing_work PASSED [ 90%]
tests/test_report.py::test_header_and_column_order_are_fixed PASSED      [ 92%]
tests/test_report.py::test_a_failed_record_keeps_its_row_with_a_status_and_na PASSED [ 94%]
tests/test_report.py::test_formula_like_cells_are_neutralised PASSED     [ 96%]
tests/test_report.py::test_missing_value_is_written_as_a_visible_na PASSED [ 98%]
tests/test_report.py::test_neutralise_leaves_normal_text_alone PASSED    [100%]

============================== 52 passed in 0.58s ==============================
```

### Hand-written expected outputs

`expected/` was written from the sample data by hand, before the extraction code
was run. The tests compare whole files, not fragments:

| Test | Compares |
| --- | --- |
| `test_full_run_matches_the_hand_written_expected_report` | `report.csv` from `data/` against `expected/expected_report.csv` (12 rows, every column) |
| `test_full_run_recommendations_match_the_expected_file` | `recommendations.txt` against `expected/expected_recommendations.txt` |
| `test_whole_mixed_log_file_matches_the_hand_written_expected_file` | every IOC and every rejection from `data/mixed_log.txt` against `expected/expected_iocs_mixed_log.txt` |
| `test_whole_auth_sample_file_matches_the_hand_written_expected_ips` | the IP list from `data/samples/auth_sample.log` against `expected/expected_ips.txt` |
| `test_triage_table_matches_the_documented_column_order` and the `triage` command | the per-IP table for `data/samples/signins_sample.csv` against `expected/expected_triage.txt` |

When a test failed, the code was changed, never the expected file. See
`AI_REVIEW.md` for the two cases where that happened.

To reproduce the committed `report.csv` exactly:

```bash
python triagekit.py run --input data --offline --frozen-time 2026-03-12T12:00:00Z
```

`--frozen-time` only fixes the `checked_at_utc` column so the comparison is
stable. Without it the same command produces the same rows with the current
time in that column.

### Cross-check with a one-liner

One number from the report, checked with a read-only pipeline instead of the
toolkit. The report says 203.0.113.45 has 6 failed SSH logins, 192.0.2.10 has 2
and 198.51.100.7 has 1:

```
$ grep -c "Failed password" data/auth.log
9
$ grep "Failed password" data/auth.log | grep -oE "from [0-9.]+" | awk '{print $2}' | sort | uniq -c
      2 192.0.2.10
      1 198.51.100.7
      6 203.0.113.45
```

The total (9) and the three per-IP counts match the toolkit and
`triage.csv`. The same check in PowerShell:

```powershell
(Select-String -Path data\auth.log -Pattern "Failed password").Count
Import-Csv data\logons.csv | Group-Object IpAddress | Select-Object Name, Count
```

---

## 10. Design decisions

**A lead, not a verdict.** The wording throughout is `lead`, `pattern`,
`evidence`, `recommend`. Nothing in the code or the output calls an address
malicious or says it was blocked. A reputation score is one source's opinion;
a low score does not prove an address is safe.

**Offline by default.** The lab intel file means the whole pipeline and the
whole test suite run with no account, no key and no internet. Live mode is a
deliberate flag, not the default.

**Two login counts, not one.** SSH and sign-in failures are separate columns
because they come from different systems and a reviewer needs to know which one
produced a lead.

**Recommendations never execute.** `recommendations.py` writes text lines and
has no access to any control. There is no function in the repository that
blocks, disables, isolates or deletes, and a test scans the source to keep it
that way.

**The `triage` table has no header row.** It is compared byte for byte with a
hand-written expected file that has none. The column order is documented here
and in the docstring.

**`--frozen-time` exists for reproducibility.** A sample report that changes
every run cannot be compared with an expected file.

---

## 11. Security practices

* The API key lives only in an environment variable, read with
  `os.environ.get`, never written to disk. Only the last four characters are
  ever displayed.
* `.gitignore` covers `.env`, `*.key`, `*.pem`, `secrets.json`, the enrichment
  cache and every Python artefact.
* The toolkit is read-only on the system: it reads files it is given and writes
  its four output files. No shell commands, no `subprocess`, no file deletion.
* The only network call is the documented enrichment, made only for public
  addresses. A test fails if any other module imports a network client.
* Every external value written to the report is protected against CSV formula
  injection: a cell starting with `=`, `+`, `-` or `@` gets a leading
  apostrophe. A test proves it.
* IOCs are defanged in the report and in the audit log, so a report cannot be
  clicked by accident.
* Bad input produces a status and a reason, never a traceback and never a lost
  record.
* No real logs, usernames or customer data appear anywhere. The data is
  synthetic and uses only documentation IP ranges and example domains.

---

## 12. Limitations

* **Synthetic data only.** This does not analyse real incidents and its results
  say nothing about real detection quality.
* **Recommend-only and read-only.** It cannot block, disable, isolate or
  delete, and it does not integrate with a firewall, an EDR or a SIEM.
* **One provider.** A single source's opinion. Live limits, plans and response
  fields can change; check the provider's current documentation, or use the
  offline mode.
* **IPv4 only for enrichment.** IPv6 addresses are extracted as text only and
  are not sent anywhere.
* **Heuristic extraction.** IPv4, common domains, MD5, SHA-1 and SHA-256 only.
  URLs with unusual formats and obfuscation beyond simple defanging
  (`[.]`, `(.)`, `[dot]`, `hxxp`, `[:]`) are out of scope.
* **Not a SIEM.** It does not collect logs, schedule itself or run
  continuously. It processes the files it is given, on demand.
* **The CSV sign-in `failed_count` column** is parsed to a number but the
  toolkit counts the `Failure` rows itself, because the rows are what can be
  verified in the file. A disagreement between the two is visible when you
  compare the column with the count.
* **Thresholds are a starting point.** `3` is a lab default; a real SOC tunes
  it against its own baseline.

---

## 13. Publish it on GitHub without a terminal

You need a browser and a free GitHub account. Nothing here needs Git installed.

**Step 1. Create the account (skip if you have one).**
Go to `https://github.com/signup`, enter an email, a password and a username,
and confirm the email GitHub sends you.

**Step 2. Create an empty public repository.**
Click the `+` at the top right, then **New repository**.
Name it `triagekit`, choose **Public**, and leave **Add a README file**,
**.gitignore** and **license** all set to *None* (this project brings its own).
Click **Create repository**.

**Step 3. Upload in four commits, so the history shows the work growing.**
On the new repository page click **Add file**, then **Upload files**. Drag the
files in, type the commit message, and click **Commit changes**. Repeat for each
group:

| Commit | Files to drag | Commit message |
| --- | --- | --- |
| 1 | `README.md`, `requirements.txt`, `.gitignore` | `Add project skeleton, dependencies and gitignore` |
| 2 | all `*.py` files at the top level (`triagekit.py`, `config.py`, `readers.py`, `analysis.py`, `iocs.py`, `enrich.py`, `report.py`, `recommendations.py`, `audit.py`) | `Add toolkit: readers, failed-login analysis, IOC extraction, enrichment, report` |
| 3 | the `tests` folder, the `data` folder and the `expected` folder | `Add offline test suite, synthetic data and hand-written expected outputs` |
| 4 | `report.csv`, `triage.csv`, `recommendations.txt`, `audit_log.txt`, `AI_REVIEW.md` | `Add sample report, recommendations, audit log and AI review` |

Dragging a folder keeps its structure, so `tests/test_iocs.py` arrives as
`tests/test_iocs.py`. If your browser will not drag a dotfile, create
`.gitignore` with **Add file**, then **Create new file**, type `.gitignore` as
the name, and paste the contents.

**Step 4. Copy the repository URL.**
The address bar reads `https://github.com/<your-account>/triagekit`. That is the
link to submit. Open it in a private window once to confirm it loads without
being signed in: that proves the repository is public.

**Step 5. Check it the way a reviewer will.**
On the repository page, click into `README.md` and confirm it renders, then open
`tests/` and confirm all seven test files are there. If anything is missing,
**Add file** again; GitHub keeps the earlier commits.

---

## 14. AI use

An AI coding assistant was used while building this project. What it was asked,
what was changed after review, and the bugs the review caught are recorded in
`AI_REVIEW.md`. Every function was checked against the hand-written expected
files, and the full test suite was run after each change.

---

## 15. Data provenance

The synthetic inputs come with the course dataset for this topic:
`auth.log`, `sign_ins.csv`, `alerts.json`, `alerts.jsonl`, `mixed_log.txt`,
`iocs.txt`, `results.json`, `samples/auth_sample.log` and
`samples/signins_sample.csv`, plus the hand-written expected outputs
`expected_triage.txt` and `expected_ips.txt`. `data/lab_intel.json` is written
for this project and contains made-up values for the documentation addresses.

Every address in the data is inside 192.0.2.0/24, 198.51.100.0/24 or
203.0.113.0/24, and every domain uses `example.com`, `example.net` or
`example.org`.
