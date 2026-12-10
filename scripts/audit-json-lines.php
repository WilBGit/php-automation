<?php

declare(strict_types=1);

function usage(): void
{
    fwrite(
        STDOUT,
        "Usage: php audit-json-lines.php --file=events.jsonl [--file=other.ndjson] [--directory=data] [--recursive] [--top=20] [--max-bytes=10000000] [--timeout=30] [--max-errors=20]\n"
    );
}

function parsePositiveInteger(string $value, string $name): int
{
    if (preg_match('/^\\d+$/', $value) !== 1 || (int) $value < 1) {
        throw new InvalidArgumentException("{$name} must be a positive integer.");
    }
    return (int) $value;
}

/** @return array{files: array<int, string>, directory: ?string, recursive: bool, top: int, max_bytes: int, timeout: int, max_errors: int} */
function parseArguments(array $arguments): array
{
    $files = [];
    $directory = null;
    $recursive = false;
    $top = 20;
    $maxBytes = 10_000_000;
    $timeout = 30;
    $maxErrors = 20;

    foreach ($arguments as $argument) {
        if (str_starts_with($argument, '--file=')) {
            $file = substr($argument, 7);
            if ($file === '') {
                throw new InvalidArgumentException('--file= must not be empty.');
            }
            $files[] = $file;
        } elseif (str_starts_with($argument, '--directory=')) {
            $directory = substr($argument, 12);
            if ($directory === '') {
                throw new InvalidArgumentException('--directory= must not be empty.');
            }
        } elseif ($argument === '--recursive') {
            $recursive = true;
        } elseif (str_starts_with($argument, '--top=')) {
            $top = parsePositiveInteger(substr($argument, 6), '--top');
        } elseif (str_starts_with($argument, '--max-bytes=')) {
            $maxBytes = parsePositiveInteger(substr($argument, 12), '--max-bytes');
        } elseif (str_starts_with($argument, '--timeout=')) {
            $timeout = parsePositiveInteger(substr($argument, 10), '--timeout');
        } elseif (str_starts_with($argument, '--max-errors=')) {
            $maxErrors = parsePositiveInteger(substr($argument, 13), '--max-errors');
        } elseif ($argument === '--help' || $argument === '-h') {
            usage();
            exit(0);
        } else {
            throw new InvalidArgumentException("Unknown argument: {$argument}");
        }
    }

    if ($files === [] && $directory === null) {
        throw new InvalidArgumentException('Supply at least one --file= or a --directory= value.');
    }
    if ($top > 1000) {
        throw new InvalidArgumentException('--top must be between 1 and 1000.');
    }
    if ($maxBytes > 100_000_000) {
        throw new InvalidArgumentException('--max-bytes must be between 1 and 100000000.');
    }
    if ($timeout > 300) {
        throw new InvalidArgumentException('--timeout must be between 1 and 300 seconds.');
    }
    if ($maxErrors > 1000) {
        throw new InvalidArgumentException('--max-errors must be between 1 and 1000.');
    }

    return [
        'files' => $files,
        'directory' => $directory,
        'recursive' => $recursive,
        'top' => $top,
        'max_bytes' => $maxBytes,
        'timeout' => $timeout,
        'max_errors' => $maxErrors,
    ];
}

function checkDeadline(float $deadline): void
{
    if (microtime(true) > $deadline) {
        throw new RuntimeException('JSON Lines scan exceeded the configured timeout.');
    }
}

function isJsonLinesFile(string $path): bool
{
    return in_array(strtolower(pathinfo($path, PATHINFO_EXTENSION)), ['jsonl', 'ndjson'], true);
}

/** @return array{files: array<int, string>, errors: array<int, array{path: string, error: string}>} */
function discoverJsonLinesFiles(
    array $requestedFiles,
    ?string $requestedDirectory,
    bool $recursive,
    float $deadline
): array {
    $files = [];
    $errors = [];

    foreach ($requestedFiles as $requestedFile) {
        try {
            checkDeadline($deadline);
            $resolved = realpath($requestedFile);
            if ($resolved === false || !is_file($resolved) || is_link($resolved)) {
                throw new RuntimeException('file does not exist or is not a regular non-symlink file');
            }
            $files[$resolved] = true;
        } catch (Throwable $error) {
            $errors[] = ['path' => $requestedFile, 'error' => $error->getMessage()];
        }
    }

    if ($requestedDirectory !== null) {
        try {
            $directory = realpath($requestedDirectory);
            if ($directory === false || !is_dir($directory)) {
                throw new RuntimeException('directory does not exist');
            }

            $iterator = $recursive
                ? new RecursiveIteratorIterator(
                    new RecursiveDirectoryIterator(
                        $directory,
                        FilesystemIterator::SKIP_DOTS | FilesystemIterator::CURRENT_AS_FILEINFO
                    )
                )
                : new FilesystemIterator(
                    $directory,
                    FilesystemIterator::SKIP_DOTS | FilesystemIterator::CURRENT_AS_FILEINFO
                );

            foreach ($iterator as $info) {
                checkDeadline($deadline);
                if (!$info instanceof SplFileInfo || $info->isLink() || !$info->isFile()) {
                    continue;
                }
                if (!$recursive && $info->getPath() !== $directory) {
                    continue;
                }
                if (!isJsonLinesFile($info->getFilename())) {
                    continue;
                }
                $resolved = $info->getRealPath();
                if ($resolved !== false) {
                    $files[$resolved] = true;
                }
            }
        } catch (Throwable $error) {
            $errors[] = ['path' => $requestedDirectory, 'error' => $error->getMessage()];
        }
    }

    $paths = array_keys($files);
    sort($paths, SORT_STRING);
    usort(
        $errors,
        static fn (array $left, array $right): int => [$left['path'], $left['error']] <=> [$right['path'], $right['error']]
    );
    return ['files' => $paths, 'errors' => $errors];
}

function jsonType(mixed $value): string
{
    return match (true) {
        $value === null => 'null',
        is_bool($value) => 'boolean',
        is_int($value) || is_float($value) => 'number',
        is_string($value) => 'string',
        is_array($value) => 'array',
        $value instanceof stdClass => 'object',
        default => get_debug_type($value),
    };
}

function sortCounterMap(array $counts): array
{
    uksort($counts, static function (string $left, string $right) use ($counts): int {
        $countComparison = $counts[$right] <=> $counts[$left];
        return $countComparison !== 0 ? $countComparison : strcmp($left, $right);
    });
    return $counts;
}

/** @return array<string, mixed> */
function auditJsonLines(string $path, int $top, int $maxBytes, float $deadline, int $maxErrors): array
{
    $size = filesize($path);
    if ($size === false) {
        throw new RuntimeException('could not determine file size');
    }
    if ($size > $maxBytes) {
        throw new RuntimeException("file exceeds --max-bytes ({$maxBytes})");
    }

    $handle = fopen($path, 'rb');
    if ($handle === false) {
        throw new RuntimeException('could not open file');
    }

    $lineNumber = 0;
    $blankLineCount = 0;
    $validJsonLineCount = 0;
    $objectRecordCount = 0;
    $nonObjectCount = 0;
    $malformedCount = 0;
    $fieldStats = [];
    $findings = [];
    $timedOut = false;

    try {
        while (($line = fgets($handle)) !== false) {
            if (microtime(true) > $deadline) {
                $timedOut = true;
                break;
            }
            $lineNumber++;
            $trimmed = trim($line);
            if ($trimmed === '') {
                $blankLineCount++;
                continue;
            }

            try {
                $decoded = json_decode($trimmed, false, 512, JSON_THROW_ON_ERROR);
            } catch (JsonException $error) {
                $malformedCount++;
                if (count($findings) < $maxErrors) {
                    $findings[] = [
                        'line' => $lineNumber,
                        'issue' => 'malformed_json',
                        'error' => $error->getMessage(),
                    ];
                }
                continue;
            }

            $validJsonLineCount++;
            if (!$decoded instanceof stdClass) {
                $nonObjectCount++;
                if (count($findings) < $maxErrors) {
                    $findings[] = [
                        'line' => $lineNumber,
                        'issue' => 'top_level_not_object',
                        'type' => jsonType($decoded),
                    ];
                }
                continue;
            }

            $objectRecordCount++;
            foreach (get_object_vars($decoded) as $field => $value) {
                if (!isset($fieldStats[$field])) {
                    $fieldStats[$field] = ['record_count' => 0, 'type_counts' => []];
                }
                $fieldStats[$field]['record_count']++;
                $type = jsonType($value);
                $fieldStats[$field]['type_counts'][$type] = ($fieldStats[$field]['type_counts'][$type] ?? 0) + 1;
            }
        }
    } finally {
        fclose($handle);
    }

    $fields = [];
    foreach ($fieldStats as $field => $stats) {
        $fields[] = [
            'name' => $field,
            'record_count' => $stats['record_count'],
            'type_counts' => sortCounterMap($stats['type_counts']),
        ];
    }
    usort(
        $fields,
        static fn (array $left, array $right): int =>
            (($right['record_count'] <=> $left['record_count']) ?: strcmp($left['name'], $right['name']))
    );
    usort(
        $findings,
        static fn (array $left, array $right): int => ($left['line'] <=> $right['line']) ?: strcmp($left['issue'], $right['issue'])
    );

    return [
        'path' => $path,
        'line_count' => $lineNumber,
        'blank_line_count' => $blankLineCount,
        'valid_json_line_count' => $validJsonLineCount,
        'object_record_count' => $objectRecordCount,
        'non_object_count' => $nonObjectCount,
        'malformed_count' => $malformedCount,
        'field_count' => count($fields),
        'fields' => array_slice($fields, 0, $top),
        'finding_count' => $malformedCount + $nonObjectCount,
        'findings' => $findings,
        'timed_out' => $timedOut,
    ];
}

try {
    $options = parseArguments(array_slice($argv, 1));
    $deadline = microtime(true) + $options['timeout'];
    $discovered = discoverJsonLinesFiles(
        $options['files'],
        $options['directory'],
        $options['recursive'],
        $deadline
    );
    $errors = $discovered['errors'];
    $reports = [];
    $timedOut = false;

    foreach ($discovered['files'] as $path) {
        try {
            checkDeadline($deadline);
            $reports[] = auditJsonLines(
                $path,
                $options['top'],
                $options['max_bytes'],
                $deadline,
                $options['max_errors']
            );
        } catch (Throwable $error) {
            if (str_contains(strtolower($error->getMessage()), 'timeout')) {
                $timedOut = true;
            }
            $errors[] = ['path' => $path, 'error' => $error->getMessage()];
        }
    }

    usort($reports, static fn (array $left, array $right): int => strcmp($left['path'], $right['path']));
    usort(
        $errors,
        static fn (array $left, array $right): int => [$left['path'], $left['error']] <=> [$right['path'], $right['error']]
    );
    $findingCount = array_sum(array_map(static fn (array $report): int => (int) $report['finding_count'], $reports));
    $timedOut = $timedOut || microtime(true) > $deadline || (bool) array_filter($reports, static fn (array $report): bool => $report['timed_out']);
    $payload = [
        'checked_at' => gmdate('c'),
        'timeout_seconds' => $options['timeout'],
        'max_bytes' => $options['max_bytes'],
        'recursive' => $options['recursive'],
        'file_count' => count($discovered['files']),
        'report_count' => count($reports),
        'finding_count' => $findingCount,
        'timed_out' => $timedOut,
        'ok' => $errors === [] && !$timedOut && $findingCount === 0 && $reports !== [],
        'errors' => $errors,
        'reports' => $reports,
        'values_note' => 'JSON values are not emitted; only line status, field names, and type counts are reported.',
    ];
    echo json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . PHP_EOL;
    exit($payload['ok'] ? 0 : 1);
} catch (Throwable $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(2);
}
