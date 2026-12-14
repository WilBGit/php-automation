<?php

declare(strict_types=1);

/**
 * Read-only, dialect-light review of SQL files for destructive operations.
 * Reports DROP TABLE/DATABASE/SCHEMA/INDEX/VIEW/TRIGGER, TRUNCATE, and DELETE
 * without a WHERE clause. This is a heuristic, not a SQL parser. Strings and
 * comments are masked before matching; no SQL is executed and no input is changed.
 *
 * Usage: php scripts/audit-sql-migration-risks.php --file=migration.sql --timeout=10
 */
function maskSql(string $sql): string
{
    $length = strlen($sql);
    $masked = $sql;
    $i = 0;
    while ($i < $length) {
        $start = $i;
        $char = $sql[$i];
        if ($char === '-' && $i + 1 < $length && $sql[$i + 1] === '-') {
            $i += 2;
            while ($i < $length && $sql[$i] !== "\n" && $sql[$i] !== "\r") { $i++; }
        } elseif ($char === '#' ) {
            while ($i < $length && $sql[$i] !== "\n" && $sql[$i] !== "\r") { $i++; }
        } elseif ($char === '/' && $i + 1 < $length && $sql[$i + 1] === '*') {
            $i += 2;
            while ($i + 1 < $length && !($sql[$i] === '*' && $sql[$i + 1] === '/')) { $i++; }
            $i = min($length, $i + 2);
        } elseif ($char === '$' && preg_match('/\G(\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$)/', $sql, $match, 0, $i) === 1) {
            $delimiter = $match[1];
            $close = strpos($sql, $delimiter, $i + strlen($delimiter));
            $i = $close === false ? $length : $close + strlen($delimiter);
        } elseif ($char === "'" || $char === '"' || $char === '`' || $char === '[') {
            $closing = $char === '[' ? ']' : $char;
            $i++;
            while ($i < $length) {
                if ($sql[$i] === '\\' && $i + 1 < $length) { $i += 2; continue; }
                if ($sql[$i] === $closing) {
                    if ($i + 1 < $length && $sql[$i + 1] === $closing) { $i += 2; continue; }
                    $i++;
                    break;
                }
                $i++;
            }
        } else {
            $i++;
            continue;
        }
        for ($position = $start; $position < $i; $position++) {
            if ($masked[$position] !== "\n" && $masked[$position] !== "\r") { $masked[$position] = ' '; }
        }
    }
    return $masked;
}

/** @return array{statement_count:int, findings:array<int, array{line:int, operation:string, issue:string}>} */
function analyzeSql(string $sql): array
{
    $masked = maskSql($sql);
    $statements = explode(';', $masked);
    $statementCount = 0;
    $findings = [];
    $destructiveTypes = ['TABLE', 'DATABASE', 'SCHEMA', 'INDEX', 'VIEW', 'TRIGGER'];
    $statementOffset = 0;
    foreach ($statements as $statement) {
        if (trim($statement) === '') {
            $statementOffset += strlen($statement) + 1;
            continue;
        }
        $statementCount++;
        preg_match_all('/[A-Za-z_][A-Za-z0-9_$]*/', $statement, $matches, PREG_OFFSET_CAPTURE);
        $tokens = array_map(static fn (array $item): array => [strtoupper($item[0]), $item[1]], $matches[0]);
        $count = count($tokens);
        for ($index = 0; $index < $count; $index++) {
            [$word, $offset] = $tokens[$index];
            $line = substr_count($masked, "\n", 0, $statementOffset + $offset) + 1;
            if ($word === 'DROP' && $index + 1 < $count && in_array($tokens[$index + 1][0], $destructiveTypes, true)) {
                $findings[] = ['line' => $line, 'operation' => 'DROP ' . $tokens[$index + 1][0], 'issue' => 'destructive_ddl'];
            } elseif ($word === 'TRUNCATE') {
                $type = ($index + 1 < $count && $tokens[$index + 1][0] === 'TABLE') ? 'TRUNCATE TABLE' : 'TRUNCATE';
                $findings[] = ['line' => $line, 'operation' => $type, 'issue' => 'removes_all_rows'];
            } elseif ($word === 'DELETE' && $index + 1 < $count && $tokens[$index + 1][0] === 'FROM') {
                $deleteHasWhere = false;
                for ($scan = $index + 2; $scan < $count; $scan++) {
                    if ($tokens[$scan][0] === 'WHERE') { $deleteHasWhere = true; break; }
                }
                if (!$deleteHasWhere) {
                    $findings[] = ['line' => $line, 'operation' => 'DELETE', 'issue' => 'missing_where_clause'];
                }
            }
        }
        $statementOffset += strlen($statement) + 1;
    }
    return ['statement_count' => $statementCount, 'findings' => $findings];
}

function positiveOption(string $value, string $name, int $maximum): int
{
    if (preg_match('/^[1-9][0-9]*$/D', $value) !== 1 || (int) $value > $maximum) {
        throw new InvalidArgumentException("{$name} must be from 1 to {$maximum}.");
    }
    return (int) $value;
}

try {
    if (PHP_SAPI !== 'cli') { throw new InvalidArgumentException('CLI only.'); }
    $file = null;
    $maxBytes = 5_000_000;
    $timeout = 30;
    foreach (array_slice($argv, 1) as $argument) {
        if (str_starts_with($argument, '--file=') && $file === null) {
            $file = substr($argument, 7);
        } elseif (str_starts_with($argument, '--max-bytes=')) {
            $maxBytes = positiveOption(substr($argument, 12), '--max-bytes', 20_000_000);
        } elseif (str_starts_with($argument, '--timeout=')) {
            $timeout = positiveOption(substr($argument, 10), '--timeout', 300);
        } elseif (in_array($argument, ['--help', '-h'], true) && count($argv) === 2) {
            echo "Usage: php audit-sql-migration-risks.php --file=PATH [--max-bytes=5000000] [--timeout=30]\n";
            exit(0);
        } else {
            throw new InvalidArgumentException('Unknown or repeated argument. Use --help.');
        }
    }
    if ($file === null || $file === '') { throw new InvalidArgumentException('Supply --file=PATH.'); }
    if (is_link($file) || !is_file($file)) { throw new InvalidArgumentException('Expected a regular non-symlink local SQL file.'); }
    $size = filesize($file);
    if ($size === false || $size > $maxBytes) { throw new InvalidArgumentException('Input exceeds --max-bytes or cannot be sized.'); }
    $started = microtime(true);
    $sql = file_get_contents($file);
    if ($sql === false || strlen($sql) > $maxBytes) { throw new RuntimeException('Could not read bounded SQL input.'); }
    $result = analyzeSql($sql);
    $timedOut = (microtime(true) - $started) > $timeout;
    $payload = [
        'file' => $file,
        'statement_count' => $result['statement_count'],
        'finding_count' => count($result['findings']),
        'timed_out' => $timedOut,
        'ok' => !$timedOut && $result['findings'] === [],
        'findings' => $result['findings'],
        'note' => 'Heuristic review only; SQL was not executed and strings/comments are ignored.',
    ];
    echo json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), PHP_EOL;
    exit($timedOut ? 2 : ($payload['ok'] ? 0 : 1));
} catch (Throwable $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(2);
}
