<?php

declare(strict_types=1);

/**
 * Flag spreadsheet formula-like CSV cells without printing cell contents.
 * This is a read-only heuristic, not a complete spreadsheet security review.
 * Usage: php scripts/audit-csv-formula-injection.php --file=./export.csv
 */
const MAX_INPUT_BYTES = 50_000_000;
const MAX_RETURNED_FINDINGS = 1000;

function parseArguments(array $arguments): array
{
    $options = ['file' => null, 'timeout' => 30, 'maxRows' => 1000000];
    foreach ($arguments as $argument) {
        if (str_starts_with($argument, '--file=') && $options['file'] === null) {
            $options['file'] = substr($argument, 7);
        } elseif (str_starts_with($argument, '--timeout=')) {
            $options['timeout'] = filter_var(substr($argument, 10), FILTER_VALIDATE_INT);
        } elseif (str_starts_with($argument, '--max-rows=')) {
            $options['maxRows'] = filter_var(substr($argument, 11), FILTER_VALIDATE_INT);
        } elseif ($argument === '--help' || $argument === '-h') {
            echo "Usage: php audit-csv-formula-injection.php --file=PATH [--timeout=30] [--max-rows=1000000]\n";
            exit(0);
        } else {
            throw new InvalidArgumentException("Unknown or repeated argument: {$argument}");
        }
    }
    if (!is_string($options['file']) || $options['file'] === '') {
        throw new InvalidArgumentException('Supply --file=PATH.');
    }
    if ($options['timeout'] === false || $options['timeout'] < 1 || $options['timeout'] > 300) {
        throw new InvalidArgumentException('--timeout must be between 1 and 300.');
    }
    if ($options['maxRows'] === false || $options['maxRows'] < 1 || $options['maxRows'] > 5000000) {
        throw new InvalidArgumentException('--max-rows must be between 1 and 5000000.');
    }
    return $options;
}

function formulaPrefix(string $cell): ?string
{
    $value = ltrim($cell, " \t\r\n\v\f");
    if ($value === '') {
        return null;
    }
    if (preg_match('/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/D', $value) === 1) {
        return null;
    }
    $prefix = $value[0];
    return in_array($prefix, ['=', '+', '-', '@'], true) ? $prefix : null;
}

function auditCsv(string $file, int $timeout, int $maxRows): array
{
    if (preg_match('~^[A-Za-z][A-Za-z0-9+.-]*://~', $file) === 1) {
        throw new RuntimeException('network and stream-wrapper URLs are not accepted; supply a local file path');
    }
    if (is_link($file) || !is_file($file)) {
        throw new RuntimeException('input must be a regular non-symlink CSV file');
    }
    $size = filesize($file);
    if ($size === false || $size > MAX_INPUT_BYTES) {
        throw new RuntimeException('input exceeds the 50 MB limit or cannot be sized');
    }
    $handle = fopen($file, 'rb');
    if ($handle === false) {
        throw new RuntimeException('cannot open CSV input');
    }
    $deadline = microtime(true) + $timeout;
    $rowNumber = 0;
    $formulaCellCount = 0;
    $findings = [];
    $truncated = false;
    try {
        while (($row = fgetcsv($handle, 0, ',', '"', '\\')) !== false) {
            if (microtime(true) > $deadline) {
                throw new RuntimeException('CSV processing exceeded the configured timeout');
            }
            if ($rowNumber >= $maxRows) {
                $truncated = true;
                break;
            }
            $rowNumber++;
            foreach ($row as $columnIndex => $cell) {
                $prefix = formulaPrefix((string) $cell);
                if ($prefix === null) {
                    continue;
                }
                $formulaCellCount++;
                if (count($findings) < MAX_RETURNED_FINDINGS) {
                    $findings[] = [
                        'row' => $rowNumber,
                        'column' => $columnIndex + 1,
                        'prefix' => $prefix,
                    ];
                }
            }
        }
    } finally {
        fclose($handle);
    }
    return [
        'rows_scanned' => $rowNumber,
        'formula_cell_count' => $formulaCellCount,
        'returned_finding_count' => count($findings),
        'truncated' => $truncated,
        'ok' => $formulaCellCount === 0 && !$truncated,
        'findings' => $findings,
        'note' => 'Heuristic flags cells beginning with =, @, or non-numeric + or - after leading whitespace; cell contents are never emitted.',
    ];
}

function main(array $argv): int
{
    try {
        if (PHP_SAPI !== 'cli') {
            throw new InvalidArgumentException('CLI only.');
        }
        $options = parseArguments(array_slice($argv, 1));
        $report = auditCsv($options['file'], $options['timeout'], $options['maxRows']);
        echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), PHP_EOL;
        return $report['ok'] ? 0 : 1;
    } catch (Throwable $error) {
        fwrite(STDERR, $error->getMessage() . PHP_EOL);
        return 2;
    }
}

if (isset($_SERVER['SCRIPT_FILENAME']) && realpath($_SERVER['SCRIPT_FILENAME']) === __FILE__) {
    exit(main($argv));
}
