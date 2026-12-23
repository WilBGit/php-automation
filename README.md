# PHP Automation

Practical PHP automation scripts, one useful addition per day.

## Repository rules

* Every script has a focused purpose, safe defaults, documentation, and a usage example.
* `catalog.json` is the duplicate guard. Do not add an idea, title, slug, purpose, file, or content hash already present in the catalog.
* Run `python3 tools/validate_catalog.py` before committing.
* Network and file operations must expose timeouts and return structured results.

## Scripts

`check-urls.php` checks one or more URLs and returns status, latency, and error details as JSON.

```bash
php ./scripts/check-urls.php \
  --url=https://example.com \
  --url=https://www.php.net
```

`summarize-csv.php` reports CSV columns, row counts, blank values, and malformed rows as JSON without modifying the input file.

```bash
php ./scripts/summarize-csv.php --file=./report.csv --timeout=10
```

`json-records-to-csv.php` converts an array of JSON objects to CSV on standard output. It reads the source file without modifying it and can take an explicit field order.

```bash
php ./scripts/json-records-to-csv.php --file=./records.json --fields=name,email
```

`find-large-files.php` scans a directory with a bounded timeout and reports files at or above a size threshold without modifying them.

```bash
php ./scripts/find-large-files.php --directory=./project --min-size=104857600 --top=20
```

`summarize-http-access-log.php` summarizes common or combined HTTP access logs by status, method, response bytes, and most-requested paths without modifying the log.

```bash
php ./scripts/summarize-http-access-log.php --file=./access.log --top=20 --timeout=30
```

`summarize-git-commits.php` reads local Git history and reports commit, author, file-change, and line-change totals without modifying the repository.

```bash
php ./scripts/summarize-git-commits.php --repository=./project --since=2026-01-01 --top=20
```

`report-php-runtime-configuration.php` reports PHP, Zend, SAPI, operating-system, extension, and allowlisted INI details without exposing environment values or file paths and without changing runtime settings.

```bash
php ./scripts/report-php-runtime-configuration.php --extension=curl --extension=openssl
```

`audit-tls-certificate-expiry.php` inspects local PEM, CRT, CER, or DER certificate files and reports public validity metadata. It flags expired or soon-to-expire certificates, never emits certificate contents or private keys, and applies a scan timeout.

```bash
php ./scripts/audit-tls-certificate-expiry.php --directory=./certs --recursive --days=30 --timeout=30
```

`audit-xml-document-structure.php` validates XML documents and reports bounded element, attribute, depth, and name-frequency metadata without emitting document values or modifying files. It uses XMLReader with network access disabled and applies a scan timeout.

```bash
php ./scripts/audit-xml-document-structure.php --directory=./xml --recursive --top=20 --timeout=30
```

`audit-composer-lock-files.php` validates Composer lock JSON and reports package counts, duplicate names, missing metadata, and package type totals without emitting versions or changing files.

```bash
php ./scripts/audit-composer-lock-files.php --directory=./projects --recursive --top=20 --timeout=30
```

`audit-json-lines.php` validates line-delimited JSON records, reports malformed or non-object lines, and summarizes field type consistency without emitting record values. It supports bounded file size and scan time.

```bash
php ./scripts/audit-json-lines.php --directory=./data --recursive --top=20 --timeout=30
```

`audit-file-name-portability.php` scans bounded file and directory names for common Windows portability issues such as reserved names, invalid characters, trailing spaces or dots, and long paths. It never modifies files and applies a scan timeout.

```bash
php ./scripts/audit-file-name-portability.php --directory=./project --recursive --max-findings=20 --timeout=30
```

`audit-icalendar-files.php` validates bounded iCalendar files for balanced components, required calendar and event properties, duplicate component UIDs, and malformed date properties without emitting event values or modifying files.

```bash
php ./scripts/audit-icalendar-files.php --directory=./calendars --recursive --max-findings=20 --timeout=30
```

`calculate-business-day-deadline.php` counts weekdays after the start date, skipping each `--holiday` supplied. This PHP 8 example returns a due date of `2026-01-08`.

```bash
php ./scripts/calculate-business-day-deadline.php --start=2026-01-02 --days=3 --holiday=2026-01-05
```

`audit-sql-migration-risks.php` flags `DROP`, `TRUNCATE`, and `DELETE FROM` without `WHERE` in a local SQL file. This is a heuristic review only; the script never executes SQL or changes the file.

```bash
php ./scripts/audit-sql-migration-risks.php --file=./migration.sql --timeout=30
```

`audit-php-deprecated-functions.php` uses PHP's tokenizer to find calls to a focused list of removed or deprecated built-ins. It ignores comments and strings; same-named user functions can still be reported.

```bash
php ./scripts/audit-php-deprecated-functions.php --file=./legacy.php --timeout=30
```

`audit-file-mime-types.php` compares common file extensions with detected MIME types. It is a read-only heuristic, skips symlinks and unsupported extensions, and does not emit file contents.

```bash
php ./scripts/audit-file-mime-types.php --directory=./uploads --recursive --max-files=1000 --timeout=30
```

`audit-csv-formula-injection.php` reports CSV cells with spreadsheet formula-like prefixes by row and column without printing cell contents or modifying the file.

```bash
php ./scripts/audit-csv-formula-injection.php --file=./export.csv --timeout=30
```

`audit-htaccess-listing-directives.php` reports local `.htaccess` directives that may enable directory listings or server signatures. It is a bounded lexical review and does not evaluate inherited Apache configuration.

```bash
php ./scripts/audit-htaccess-listing-directives.php --file=./public/.htaccess
```

`audit-robots-txt-directives.php` reports malformed, unknown, duplicate, or misplaced directives in a local `robots.txt` file. It is a bounded lexical review and never fetches URLs.

```bash
php ./scripts/audit-robots-txt-directives.php --file=./public/robots.txt
```

## Catalog

See [`catalog.json`](./catalog.json) for the machine-readable history of scripts, topics, dates, and SHA-256 hashes.
