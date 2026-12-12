<?php

declare(strict_types=1);

function usage(): void
{
    fwrite(
        STDOUT,
        "Usage: php audit-icalendar-files.php --file=calendar.ics [--file=other.ics] [--directory=calendars] [--recursive] [--max-files=1000] [--max-bytes=5000000] [--max-findings=100] [--timeout=30]\n"
    );
}

function parsePositiveInteger(string $value, string $name): int
{
    if (preg_match('/^\\d+$/', $value) !== 1 || (int) $value < 1) {
        throw new InvalidArgumentException("{$name} must be a positive integer.");
    }
    return (int) $value;
}

/** @return array{files: array<int, string>, directory: ?string, recursive: bool, max_files: int, max_bytes: int, max_findings: int, timeout: int} */
function parseArguments(array $arguments): array
{
    $files = [];
    $directory = null;
    $recursive = false;
    $maxFiles = 1000;
    $maxBytes = 5_000_000;
    $maxFindings = 100;
    $timeout = 30;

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
        } elseif (str_starts_with($argument, '--max-files=')) {
            $maxFiles = parsePositiveInteger(substr($argument, 12), '--max-files');
        } elseif (str_starts_with($argument, '--max-bytes=')) {
            $maxBytes = parsePositiveInteger(substr($argument, 12), '--max-bytes');
        } elseif (str_starts_with($argument, '--max-findings=')) {
            $maxFindings = parsePositiveInteger(substr($argument, 15), '--max-findings');
        } elseif (str_starts_with($argument, '--timeout=')) {
            $timeout = parsePositiveInteger(substr($argument, 10), '--timeout');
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
    if ($maxFiles > 10_000) {
        throw new InvalidArgumentException('--max-files must be between 1 and 10000.');
    }
    if ($maxBytes > 100_000_000) {
        throw new InvalidArgumentException('--max-bytes must be between 1 and 100000000.');
    }
    if ($maxFindings > 1000) {
        throw new InvalidArgumentException('--max-findings must be between 1 and 1000.');
    }
    if ($timeout > 300) {
        throw new InvalidArgumentException('--timeout must be between 1 and 300 seconds.');
    }

    return [
        'files' => $files,
        'directory' => $directory,
        'recursive' => $recursive,
        'max_files' => $maxFiles,
        'max_bytes' => $maxBytes,
        'max_findings' => $maxFindings,
        'timeout' => $timeout,
    ];
}

function checkDeadline(float $deadline): void
{
    if (microtime(true) > $deadline) {
        throw new RuntimeException('iCalendar scan exceeded the configured timeout.');
    }
}

function isIcalendarFile(string $path): bool
{
    return in_array(strtolower(pathinfo($path, PATHINFO_EXTENSION)), ['ics', 'ical', 'ifb'], true);
}

/** @param array<int, array<string, mixed>> $issues */
function recordIssue(
    array &$issues,
    int &$issueCount,
    int $maxFindings,
    string $code,
    int $line = 0,
    ?string $component = null,
    ?string $property = null
): void {
    $issueCount++;
    if (count($issues) >= $maxFindings) {
        return;
    }
    $issue = ['code' => $code, 'line' => $line];
    if ($component !== null) {
        $issue['component'] = $component;
    }
    if ($property !== null) {
        $issue['property'] = $property;
    }
    $issues[] = $issue;
}

/** @return array{files: array<int, string>, errors: array<int, array{path: string, error: string}>} */
function discoverIcalendarFiles(
    array $requestedFiles,
    ?string $requestedDirectory,
    bool $recursive,
    int $maxFiles,
    float $deadline
): array {
    $files = [];
    $errors = [];

    foreach ($requestedFiles as $requestedFile) {
        try {
            checkDeadline($deadline);
            if (is_link($requestedFile)) {
                throw new RuntimeException('file is a symbolic link');
            }
            $resolved = realpath($requestedFile);
            if ($resolved === false || !is_file($resolved)) {
                throw new RuntimeException('file does not exist or is not a regular file');
            }
            $files[$resolved] = true;
        } catch (Throwable $error) {
            $errors[] = ['path' => $requestedFile, 'error' => $error->getMessage()];
        }
    }

    if ($requestedDirectory !== null) {
        try {
            checkDeadline($deadline);
            if (is_link($requestedDirectory)) {
                throw new RuntimeException('directory is a symbolic link');
            }
            $directory = realpath($requestedDirectory);
            if ($directory === false || !is_dir($directory)) {
                throw new RuntimeException('directory does not exist or is not a regular directory');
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
                if (!isIcalendarFile($info->getFilename())) {
                    continue;
                }
                $resolved = $info->getRealPath();
                if ($resolved === false) {
                    continue;
                }
                if (!isset($files[$resolved]) && count($files) >= $maxFiles) {
                    $errors[] = [
                        'path' => $requestedDirectory,
                        'error' => "file count exceeds --max-files ({$maxFiles})",
                    ];
                    break;
                }
                $files[$resolved] = true;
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

function validDateValue(string $value): bool
{
    if (preg_match('/^(\\d{4})(\\d{2})(\\d{2})$/', $value, $matches) === 1) {
        return checkdate((int) $matches[2], (int) $matches[3], (int) $matches[1]);
    }
    if (preg_match('/^(\\d{4})(\\d{2})(\\d{2})T(\\d{2})(\\d{2})(\\d{2})(Z?)$/', $value, $matches) === 1) {
        return checkdate((int) $matches[2], (int) $matches[3], (int) $matches[1])
            && (int) $matches[4] <= 23
            && (int) $matches[5] <= 59
            && (int) $matches[6] <= 59;
    }
    return false;
}

/** @param array<string, mixed> $frame */
function validateComponentFrame(
    array $frame,
    array &$issues,
    int &$issueCount,
    int $maxFindings,
    array &$seenUids
): void {
    $name = (string) $frame['name'];
    $line = (int) $frame['line'];
    /** @var array<string, int> $propertyCounts */
    $propertyCounts = $frame['property_counts'];
    $required = match ($name) {
        'VCALENDAR' => ['VERSION', 'PRODID'],
        'VEVENT', 'VTODO', 'VJOURNAL' => ['UID', 'DTSTAMP'],
        default => [],
    };

    foreach ($required as $property) {
        if (($propertyCounts[$property] ?? 0) === 0) {
            recordIssue($issues, $issueCount, $maxFindings, 'missing_required_property', $line, $name, $property);
        }
    }
    foreach (['VERSION', 'PRODID', 'UID', 'DTSTAMP'] as $property) {
        if (($propertyCounts[$property] ?? 0) > 1) {
            recordIssue($issues, $issueCount, $maxFindings, 'duplicate_property', $line, $name, $property);
        }
    }

    /** @var array<int, array{value: string, line: int}> $uids */
    $uids = $frame['uids'];
    foreach ($uids as $uid) {
        $value = $uid['value'];
        if ($value === '') {
            recordIssue($issues, $issueCount, $maxFindings, 'empty_property_value', $uid['line'], $name, 'UID');
            continue;
        }
        $key = $name . "\0" . $value;
        if (isset($seenUids[$key])) {
            recordIssue($issues, $issueCount, $maxFindings, 'duplicate_uid', $uid['line'], $name, 'UID');
        } else {
            $seenUids[$key] = true;
        }
    }
}

/** @return array<string, mixed> */
function auditIcalendarFile(string $path, int $maxBytes, int $maxFindings, float $deadline): array
{
    checkDeadline($deadline);
    $size = filesize($path);
    if ($size === false) {
        throw new RuntimeException('could not determine file size');
    }
    if ($size > $maxBytes) {
        throw new RuntimeException("file exceeds --max-bytes ({$maxBytes})");
    }
    $raw = file_get_contents($path);
    if ($raw === false) {
        throw new RuntimeException('could not read file');
    }

    $issues = [];
    $issueCount = 0;
    if (@preg_match('//u', $raw) !== 1) {
        recordIssue($issues, $issueCount, $maxFindings, 'invalid_utf8');
    }

    $physicalLines = preg_split('/\r\n|\n|\r/', $raw);
    if ($physicalLines === false) {
        throw new RuntimeException('could not split calendar lines');
    }
    $unfolded = [];
    $lastIndex = null;
    $physicalLineCount = count($physicalLines);
    foreach ($physicalLines as $index => $physicalLine) {
        checkDeadline($deadline);
        $lineNumber = $index + 1;
        $isTrailingSplit = $index === $physicalLineCount - 1 && $physicalLine === '' && preg_match('/(?:\r\n|\n|\r)$/s', $raw) === 1;
        if ($isTrailingSplit) {
            continue;
        }
        if ($physicalLine !== '' && ($physicalLine[0] === ' ' || $physicalLine[0] === "\t")) {
            if ($lastIndex === null) {
                recordIssue($issues, $issueCount, $maxFindings, 'continuation_without_property', $lineNumber);
                continue;
            }
            $unfolded[$lastIndex]['text'] .= substr($physicalLine, 1);
            continue;
        }
        $unfolded[] = ['line' => $lineNumber, 'text' => $physicalLine];
        $lastIndex = count($unfolded) - 1;
    }

    $stack = [];
    $rootCount = 0;
    $componentCounts = [];
    $seenUids = [];

    foreach ($unfolded as $record) {
        checkDeadline($deadline);
        $lineNumber = (int) $record['line'];
        $line = (string) $record['text'];
        if ($line === '') {
            recordIssue($issues, $issueCount, $maxFindings, 'blank_line', $lineNumber);
            continue;
        }

        $colon = strpos($line, ':');
        if ($colon === false) {
            recordIssue($issues, $issueCount, $maxFindings, 'malformed_line', $lineNumber);
            continue;
        }
        $left = substr($line, 0, $colon);
        $value = substr($line, $colon + 1);
        if (strcasecmp($left, 'BEGIN') === 0) {
            $name = strtoupper($value);
            if (preg_match('/^[A-Z][A-Z0-9-]*$/', $name) !== 1) {
                recordIssue($issues, $issueCount, $maxFindings, 'invalid_component_name', $lineNumber);
                continue;
            }
            if ($stack === []) {
                $rootCount++;
                if ($name !== 'VCALENDAR') {
                    recordIssue($issues, $issueCount, $maxFindings, 'root_not_vcalendar', $lineNumber, $name);
                }
                if ($rootCount > 1) {
                    recordIssue($issues, $issueCount, $maxFindings, 'multiple_calendar_roots', $lineNumber, $name);
                }
            } elseif ($name === 'VCALENDAR') {
                recordIssue($issues, $issueCount, $maxFindings, 'nested_calendar', $lineNumber, $name);
            }
            $stack[] = [
                'name' => $name,
                'line' => $lineNumber,
                'property_counts' => [],
                'uids' => [],
            ];
            $componentCounts[$name] = ($componentCounts[$name] ?? 0) + 1;
            continue;
        }
        if (strcasecmp($left, 'END') === 0) {
            $name = strtoupper($value);
            if ($stack === []) {
                recordIssue($issues, $issueCount, $maxFindings, 'unmatched_end', $lineNumber, $name);
                continue;
            }
            $frame = array_pop($stack);
            if ($frame['name'] !== $name) {
                recordIssue($issues, $issueCount, $maxFindings, 'mismatched_end', $lineNumber, (string) $frame['name']);
            }
            validateComponentFrame($frame, $issues, $issueCount, $maxFindings, $seenUids);
            continue;
        }

        if (preg_match('/^([A-Za-z][A-Za-z0-9-]*)(?:;[^:]*)?:(.*)$/s', $line, $matches) !== 1) {
            recordIssue($issues, $issueCount, $maxFindings, 'malformed_property', $lineNumber);
            continue;
        }
        $property = strtoupper($matches[1]);
        if ($stack === []) {
            recordIssue($issues, $issueCount, $maxFindings, 'property_outside_component', $lineNumber, null, $property);
            continue;
        }
        $stackIndex = count($stack) - 1;
        $stack[$stackIndex]['property_counts'][$property] = ($stack[$stackIndex]['property_counts'][$property] ?? 0) + 1;
        if ($property === 'UID') {
            $stack[$stackIndex]['uids'][] = ['value' => $matches[2], 'line' => $lineNumber];
        }
        if (in_array($property, ['DTSTART', 'DTEND', 'DTSTAMP', 'DUE', 'CREATED', 'LAST-MODIFIED', 'COMPLETED', 'RECURRENCE-ID'], true)
            && !validDateValue($matches[2])) {
            recordIssue($issues, $issueCount, $maxFindings, 'malformed_date', $lineNumber, (string) $stack[$stackIndex]['name'], $property);
        }
    }

    while ($stack !== []) {
        $frame = array_pop($stack);
        recordIssue($issues, $issueCount, $maxFindings, 'unclosed_component', (int) $frame['line'], (string) $frame['name']);
        validateComponentFrame($frame, $issues, $issueCount, $maxFindings, $seenUids);
    }
    if ($rootCount === 0) {
        recordIssue($issues, $issueCount, $maxFindings, 'missing_calendar_root');
    }

    ksort($componentCounts, SORT_STRING);
    usort(
        $issues,
        static fn (array $left, array $right): int =>
            [$left['line'], $left['code'], $left['property'] ?? '', $left['component'] ?? '']
            <=> [$right['line'], $right['code'], $right['property'] ?? '', $right['component'] ?? '']
    );
    return [
        'path' => $path,
        'byte_count' => $size,
        'physical_line_count' => $physicalLineCount,
        'unfolded_line_count' => count($unfolded),
        'root_count' => $rootCount,
        'component_counts' => $componentCounts,
        'issue_count' => $issueCount,
        'returned_issue_count' => count($issues),
        'valid_calendar' => $issueCount === 0 && $rootCount === 1,
        'issues' => $issues,
    ];
}

try {
    $options = parseArguments(array_slice($argv, 1));
    $deadline = microtime(true) + $options['timeout'];
    $discovered = discoverIcalendarFiles(
        $options['files'],
        $options['directory'],
        $options['recursive'],
        $options['max_files'],
        $deadline
    );
    $errors = $discovered['errors'];
    $reports = [];
    $timedOut = false;

    foreach ($discovered['files'] as $path) {
        try {
            checkDeadline($deadline);
            $reports[] = auditIcalendarFile(
                $path,
                $options['max_bytes'],
                $options['max_findings'],
                $deadline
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
    $issueCount = array_sum(array_map(static fn (array $report): int => (int) $report['issue_count'], $reports));
    $returnedIssueCount = array_sum(array_map(static fn (array $report): int => (int) $report['returned_issue_count'], $reports));
    $timedOut = $timedOut || microtime(true) > $deadline;
    $payload = [
        'checked_at' => gmdate('c'),
        'timeout_seconds' => $options['timeout'],
        'max_bytes' => $options['max_bytes'],
        'max_findings' => $options['max_findings'],
        'recursive' => $options['recursive'],
        'file_count' => count($discovered['files']),
        'report_count' => count($reports),
        'issue_count' => $issueCount,
        'returned_issue_count' => $returnedIssueCount,
        'timed_out' => $timedOut,
        'ok' => $errors === [] && !$timedOut && $issueCount === 0 && $reports !== [],
        'errors' => $errors,
        'reports' => $reports,
        'values_note' => 'Calendar property values and event identifiers are never emitted; only structural metadata and issue codes are reported.',
    ];
    echo json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . PHP_EOL;
    exit($payload['ok'] ? 0 : 1);
} catch (Throwable $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(2);
}
