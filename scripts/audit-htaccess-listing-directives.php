#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Audit a local Apache .htaccess file for directives that may enable directory
 * listings. This is a bounded lexical check, not an evaluation of inherited
 * Apache configuration. It never edits files or makes network requests.
 * Usage: php scripts/audit-htaccess-listing-directives.php --file=./public/.htaccess
 */
const MAX_FILE_BYTES = 2_000_000;
const MAX_LINES = 100_000;
const MAX_FINDINGS = 2_000;

/** @return array{findings: list<array{line:int, issue:string}>, line_count:int, ok:bool} */
function auditLines(array $lines): array
{
    $findings = [];
    $lineCount = 0;
    foreach ($lines as $index => $line) {
        $lineCount++;
        if ($lineCount > MAX_LINES) {
            throw new RuntimeException('line count exceeds safety limit');
        }
        $trimmed = trim($line);
        if ($trimmed === '' || str_starts_with($trimmed, '#')) {
            continue;
        }
        $parts = preg_split('/\s+/', $trimmed) ?: [];
        if ($parts === []) {
            continue;
        }
        $directive = strtolower(array_shift($parts));
        $issue = null;
        if ($directive === 'options') {
            $listingEnabled = false;
            foreach ($parts as $option) {
                $option = strtolower($option);
                if ($option === 'all' || $option === '+all') {
                    $listingEnabled = true;
                } elseif ($option === 'indexes' || $option === '+indexes') {
                    $listingEnabled = true;
                } elseif ($option === '-indexes') {
                    $listingEnabled = false;
                }
            }
            if ($listingEnabled) {
                $issue = 'may_enable_directory_listing';
            }
        } elseif ($directive === 'serversignature' && isset($parts[0]) && strtolower($parts[0]) === 'on') {
            $issue = 'server_signature_enabled';
        }
        if ($issue !== null && count($findings) < MAX_FINDINGS) {
            $findings[] = ['line' => $index + 1, 'issue' => $issue];
        }
    }
    return [
        'findings' => $findings,
        'line_count' => $lineCount,
        'ok' => $findings === [],
    ];
}

function parseArguments(array $argv): ?string
{
    $file = null;
    foreach ($argv as $argument) {
        if ($argument === '--help' || $argument === '-h') {
            return null;
        }
        if (str_starts_with($argument, '--file=') && $file === null) {
            $file = substr($argument, 7);
        } else {
            throw new InvalidArgumentException('expected one --file=PATH argument');
        }
    }
    if ($file === null || $file === '') {
        throw new InvalidArgumentException('supply --file=PATH');
    }
    return $file;
}

function main(array $argv): int
{
    try {
        $file = parseArguments($argv);
        if ($file === null) {
            fwrite(STDOUT, "Usage: php audit-htaccess-listing-directives.php --file=PATH\n");
            return 0;
        }
        if (is_link($file) || !is_file($file)) {
            throw new RuntimeException('input must be a regular non-symlink file');
        }
        $size = filesize($file);
        if ($size === false || $size > MAX_FILE_BYTES) {
            throw new RuntimeException('input exceeds the 2 MB safety limit');
        }
        $contents = file_get_contents($file);
        if ($contents === false) {
            throw new RuntimeException('could not read input');
        }
        $report = auditLines(preg_split('/\r\n|\n|\r/', $contents) ?: []);
        $report['file'] = basename($file);
        $report['note'] = 'Lexical review only; inherited Apache configuration and directive context are not evaluated.';
        fwrite(STDOUT, json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n");
        return $report['ok'] ? 0 : 1;
    } catch (Throwable $error) {
        fwrite(STDERR, 'input error: ' . $error->getMessage() . "\n");
        return 2;
    }
}

if (PHP_SAPI === 'cli' && isset($_SERVER['SCRIPT_FILENAME']) && realpath((string)$_SERVER['SCRIPT_FILENAME']) === __FILE__) {
    exit(main(array_slice($argv, 1)));
}
