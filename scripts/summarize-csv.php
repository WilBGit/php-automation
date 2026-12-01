<?php

declare(strict_types=1);

function usage(): void
{
    fwrite(STDOUT, "Usage: php summarize-csv.php --file=report.csv [--delimiter=,] [--timeout=10]\n");
}

function parseArguments(array $arguments): array
{
    $file = null;
    $delimiter = ',';
    $timeout = 10;

    foreach ($arguments as $argument) {
        if (str_starts_with($argument, '--file=')) {
            $file = substr($argument, 7);
        } elseif (str_starts_with($argument, '--delimiter=')) {
            $delimiter = substr($argument, 12);
        } elseif (str_starts_with($argument, '--timeout=')) {
            $timeout = (int) substr($argument, 10);
        } elseif ($argument === '--help' || $argument === '-h') {
            usage();
            exit(0);
        } else {
            throw new InvalidArgumentException("Unknown argument: {$argument}");
        }
    }

    if ($file === null || $file === '') {
        throw new InvalidArgumentException('A --file= value is required.');
    }
    if (strlen($delimiter) !== 1) {
        throw new InvalidArgumentException('The delimiter must be exactly one character.');
    }
    if ($timeout < 1 || $timeout > 300) {
        throw new InvalidArgumentException('The timeout must be between 1 and 300 seconds.');
    }

    return ['file' => $file, 'delimiter' => $delimiter, 'timeout' => $timeout];
}

function isBlankCsvRow(array $row): bool
{
    return count($row) === 1 && trim((string) ($row[0] ?? '')) === '';
}

function summarizeCsv(string $path, string $delimiter, int $timeout): array
{
    if (!is_file($path)) {
        throw new RuntimeException("CSV file does not exist: {$path}");
    }

    $handle = fopen($path, 'rb');
    if ($handle === false) {
        throw new RuntimeException("Could not open CSV file: {$path}");
    }
    $deadline = microtime(true) + $timeout;
    $checkTimeout = static function () use ($deadline): void {
        if (microtime(true) > $deadline) {
            throw new RuntimeException('CSV processing exceeded the configured timeout.');
        }
    };

    $lineNumber = 0;
    $headerRow = null;
    while (($row = fgetcsv($handle, null, $delimiter, '"', '\\')) !== false) {
        $checkTimeout();
        $lineNumber++;
        if (!isBlankCsvRow($row)) {
            $headerRow = $row;
            break;
        }
    }

    if ($headerRow === null) {
        fclose($handle);
        throw new RuntimeException('CSV file has no header row.');
    }

    $headers = array_map(static fn ($value): string => trim((string) $value), $headerRow);
    if (isset($headers[0])) {
        $headers[0] = preg_replace('/^\xEF\xBB\xBF/', '', $headers[0]) ?? $headers[0];
    }
    if ($headers === [] || in_array('', $headers, true)) {
        fclose($handle);
        throw new RuntimeException('CSV header contains an empty column name.');
    }

    $seen = [];
    foreach ($headers as $header) {
        $key = strtolower($header);
        if (isset($seen[$key])) {
            fclose($handle);
            throw new RuntimeException("CSV header contains a duplicate column: {$header}");
        }
        $seen[$key] = true;
    }

    $blankCounts = array_fill_keys($headers, 0);
    $rowCount = 0;
    $malformedRows = [];
    $columnCount = count($headers);

    while (($row = fgetcsv($handle, null, $delimiter, '"', '\\')) !== false) {
        $checkTimeout();
        $lineNumber++;
        if (isBlankCsvRow($row)) {
            continue;
        }

        $rowCount++;
        if (count($row) !== $columnCount) {
            $malformedRows[] = $lineNumber;
        }

        for ($index = 0; $index < $columnCount; $index++) {
            if (!array_key_exists($index, $row) || trim((string) $row[$index]) === '') {
                $blankCounts[$headers[$index]]++;
            }
        }
    }
    fclose($handle);

    return [
        'file' => realpath($path) ?: $path,
        'delimiter' => $delimiter,
        'timeout_seconds' => $timeout,
        'columns' => $headers,
        'row_count' => $rowCount,
        'blank_counts' => $blankCounts,
        'malformed_rows' => $malformedRows,
    ];
}

try {
    $options = parseArguments(array_slice($argv, 1));
    $summary = summarizeCsv($options['file'], $options['delimiter'], $options['timeout']);
    echo json_encode($summary, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL;
    exit($summary['malformed_rows'] === [] ? 0 : 1);
} catch (Throwable $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(2);
}
