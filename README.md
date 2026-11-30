# PHP Automation

Practical PHP automation scripts, one useful addition per day.

## Repository rules

* Every script has a focused purpose, safe defaults, documentation, and a usage example.
* `catalog.json` is the duplicate guard. Do not add an idea, title, slug, purpose, file, or content hash already present in the catalog.
* Run `python3 tools/validate_catalog.py` before committing.
* Network and file operations must expose timeouts and return structured results.

## Current script

`check-urls.php` checks one or more URLs and returns status, latency, and error details as JSON.

```bash
php ./scripts/check-urls.php \
  --url=https://example.com \
  --url=https://www.php.net
```

## Catalog

See [`catalog.json`](./catalog.json) for the machine-readable history of scripts, topics, dates, and SHA-256 hashes.
