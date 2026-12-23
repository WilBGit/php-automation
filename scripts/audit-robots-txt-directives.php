#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Audit a local robots.txt file for malformed or questionable directives.
 * This is a bounded lexical review. It never makes network requests or edits
 * the file. Usage: php scripts/audit-robots-txt-directives.php --file=PATH
 */
const MAX_FILE_BYTES = 2_000_000;
const MAX_LINES = 100_000;
const MAX_FINDINGS = 2_000;

/** @param array<int, array{line:int, issue:string, directive:?string}> $findings */
function addFinding(array &$findings, int $line, string $issue, ?string $directive): void
{
    if (count($findings) < MAX_FINDINGS) {
        $findings[] = ['line' => $line, 'issue' => $issue, 'directive' => $directive];
    }
}

/** @return array{findings: list<array{line:int, issue:string, directive:?string}>, line_count:int, ok:bool, truncated:bool} */
function auditLines(array $lines): array
{
    $findings = [];
    $lineCount = 0;
    $seenUserAgents = [];
    $seenSitemaps = [];
    $hasUserAgent = false;
    $knownDirectives = [
        'user-agent', 'allow', 'disallow', 'sitemap', 'host', 'crawl-delay',
        'request-rate', 'visit-time', 'clean-param', 'noindex',
    ];
    foreach ($lines as $lineNumber => $line) {
        $lineCount++;
        if ($lineCount > MAX_LINES) {
            addFinding($findings, $lineCount, 'line_count_exceeds_limit', null);
            break;
        }
        $withoutComment = preg_replace('/\s+#.*$/', '', $line);
        $trimmed = trim($withoutComment === null ? $line : $withoutComment);
        if ($trimmed === '' || str_starts_with($trimmed, '#')) {
            continue;
        }
        $parts = explode(':', $trimmed, 2);
        if (count($parts) !== 2 || trim($parts[0]) === '') {
            addFinding($findings, $lineNumber + 1, 'missing_directive_separator', null);
            continue;
        }
        $directive = strtolower(trim($parts[0]));
        $value = trim($parts[1]);
        if (!in_array($directive, $knownDirectives, true)) {
            addFinding($findings, $lineNumber + 1, 'unknown_directive', $directive);
            continue;
        }
        if ($value === '') {
            addFinding($findings, $lineNumber + 1, 'empty_directive_value', $directive);
            continue;
        }
        if ($directive === 'user-agent') {
            $normalizedAgent = strtolower($value);
            if (isset($seenUserAgents[$normalizedAgent])) {
                addFinding($findings, $lineNumber + 1, 'duplicate_user_agent', $directive);
            }
            $seenUserAgents[$normalizedAgent] = true;
            $hasUserAgent = true;
        } elseif (in_array($directive, ['allow', 'disallow', 'crawl-delay', 'request-rate', 'visit-time', 'clean-param'], true) && !$hasUserAgent) {
            addFinding($findings, $lineNumber + 1, 'directive_before_user_agent', $directive);
        } elseif ($directive === 'sitemap') {
            if (preg_match('/^https?:\/\/[^\s]+$/i', $value) !== 1) {
                addFinding($findings, $lineNumber + 1, 'sitemap_must_be_absolute_http_url', $directive);
            }
            $normalizedSitemap = strtolower($value);
            if (isset($seenSitemaps[$normalizedSitemap])) {
                addFinding($findings, $lineNumber + 1, 'duplicate_sitemap', $directive);
            }
            $seenSitemaps[$normalizedSitemap] = true;
        }
    }
    $truncated = $lineCount > MAX_LINES || count($findings) >= MAX_FINDINGS;
    return [
        'findings' => $findings,
        'line_count' => $lineCount,
        'ok' => $findings === [],
        'truncated' => $truncated,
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
            fwrite(STDOUT, "Usage: php audit-robots-txt-directives.php --file=PATH\n");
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
        $report['note'] = 'Lexical review only; robots.txt interpretation by crawlers is not evaluated and no URLs are fetched.';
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