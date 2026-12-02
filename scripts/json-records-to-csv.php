<?php

declare(strict_types=1);

function usage(): void
{
    fwrite(STDOUT, "Usage: php json-records-to-csv.php --file=records.json [--fields=name,email] [--delimiter=,] [--timeout=10]\n");
}

/** @return array{file: string, fields: ?array, delimiter: string, timeout: int} */
function parseArguments(array $arguments): array
{
    $file = null;
    $fields = null;
    $delimiter = ',';
    $timeout = 10;

    foreach ($arguments as $argument) {
        if (str_starts_with($argument, '--file=')) {
            $file = substr($argument, 7);
        } elseif (str_starts_with($argument, '--fields=')) {
            $rawFields = substr($argument, 9);
            $fields = array_values(array_filter(
                array_map(static fn (string $field): string => trim($field), explode(',', $rawFields)),
                static fn (string $field): bool => $field !== ''
            ));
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
    if ($fields !== null && count($fields) !== count(array_unique($fields))) {
        throw new InvalidArgumentException('The --fields= list must not contain duplicates.');
    }

    return [
        'file' => $file,
        'fields' => $fields,
        'delimiter' => $delimiter,
        'timeout' => $timeout,
    ];
}

function csvValue(mixed $value): string
{
    if ($value === null) {
        return '';
    }
    if (is_bool($value)) {
        return $value ? 'true' : 'false';
    }
    if (is_scalar($value)) {
        return (string) $value;
    }

    return json_encode($value, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
}

/** @return array{fields: array<int, string>, records: array<int, array<string, mixed>>} */
function readJsonRecords(string $path, ?array $requestedFields, int $timeout): array
{
    if (!is_file($path)) {
        throw new RuntimeException("JSON file does not exist: {$path}");
    }

    $started = microtime(true);
    $contents = file_get_contents($path);
    if ($contents === false) {
        throw new RuntimeException("Could not read JSON file: {$path}");
    }
    if (microtime(true) - $started > $timeout) {
        throw new RuntimeException('JSON processing exceeded the configured timeout.');
    }

    try {
        $records = json_decode($contents, true, 512, JSON_THROW_ON_ERROR);
    } catch (JsonException $error) {
        throw new RuntimeException('Invalid JSON: ' . $error->getMessage(), 0, $error);
    }

    if (!is_array($records)) {
        throw new RuntimeException('The JSON document must contain an array of objects.');
    }

    foreach ($records as $index => $record) {
        if (!is_array($record)) {
            throw new RuntimeException("Record {$index} is not a JSON object.");
        }
    }

    $fields = $requestedFields ?? [];
    if ($requestedFields === null) {
        foreach ($records as $record) {
            foreach (array_keys($record) as $field) {
                $field = (string) $field;
                if (!in_array($field, $fields, true)) {
                    $fields[] = $field;
                }
            }
        }
    }

    if ($fields === []) {
        throw new RuntimeException('No fields were found. Supply --fields= for empty records.');
    }

    return ['fields' => $fields, 'records' => $records];
}

function writeCsvRow(array $row, string $delimiter): void
{
    if (fputcsv(STDOUT, $row, $delimiter, '"', '\\') === false) {
        throw new RuntimeException('Could not write CSV output.');
    }
}

try {
    $options = parseArguments(array_slice($argv, 1));
    $data = readJsonRecords($options['file'], $options['fields'], $options['timeout']);
    writeCsvRow($data['fields'], $options['delimiter']);

    foreach ($data['records'] as $record) {
        $row = [];
        foreach ($data['fields'] as $field) {
            $row[] = csvValue($record[$field] ?? null);
        }
        writeCsvRow($row, $options['delimiter']);
    }
} catch (Throwable $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(2);
}
