<?php

declare(strict_types=1);

function usage(): void
{
    fwrite(
        STDOUT,
        "Usage: php audit-file-name-portability.php --file=path [--file=other] [--directory=path] [--recursive] [--max-files=1000] [--max-findings=100] [--max-path-length=240] [--timeout=30]\n"
    );
}

function parsePositiveInteger(string $value, string $name): int
{
    if (preg_match('/^\\d+$/', $value) !== 1 || (int) $value < 1) {
        throw new InvalidArgumentException("{$name} must be a positive integer.");
    }
    return (int) $value;
}

/** @return array{files: array<int, string>, directory: ?string, recursive: bool, max_files: int, max_findings: int, max_path_length: int, timeout: int} */
function parseArguments(array $arguments): array
{
    $files = [];
    $directory = null;
    $recursive = false;
    $maxFiles = 1000;
    $maxFindings = 100;
    $maxPathLength = 240;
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
        } elseif (str_starts_with($argument, '--max-findings=')) {
            $maxFindings = parsePositiveInteger(substr($argument, 15), '--max-findings');
        } elseif (str_starts_with($argument, '--max-path-length=')) {
            $maxPathLength = parsePositiveInteger(substr($argument, 18), '--max-path-length');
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
    if ($maxFindings > 1000) {
        throw new InvalidArgumentException('--max-findings must be between 1 and 1000.');
    }
    if ($maxPathLength > 32_767) {
        throw new InvalidArgumentException('--max-path-length must be between 1 and 32767.');
    }
    if ($timeout > 300) {
        throw new InvalidArgumentException('--timeout must be between 1 and 300 seconds.');
    }

    return [
        'files' => $files,
        'directory' => $directory,
        'recursive' => $recursive,
        'max_files' => $maxFiles,
        'max_findings' => $maxFindings,
        'max_path_length' => $maxPathLength,
        'timeout' => $timeout,
    ];
}

function checkDeadline(float $deadline): void
{
    if (microtime(true) > $deadline) {
        throw new RuntimeException('File-name portability scan exceeded the configured timeout.');
    }
}

/** @return array{paths: array<int, string>, errors: array<int, array{path: string, error: string}>} */
function discoverPaths(
    array $requestedFiles,
    ?string $requestedDirectory,
    bool $recursive,
    int $maxFiles,
    float $deadline
): array {
    $paths = [];
    $errors = [];

    foreach ($requestedFiles as $requestedFile) {
        try {
            checkDeadline($deadline);
            $resolved = realpath($requestedFile);
            if ($resolved === false || !is_file($resolved) || is_link($resolved)) {
                throw new RuntimeException('file does not exist or is not a regular non-symlink file');
            }
            $paths[$resolved] = true;
        } catch (Throwable $error) {
            $errors[] = ['path' => $requestedFile, 'error' => $error->getMessage()];
        }
    }

    if ($requestedDirectory !== null) {
        try {
            checkDeadline($deadline);
            $directory = realpath($requestedDirectory);
            if ($directory === false || !is_dir($directory) || is_link($directory)) {
                throw new RuntimeException('directory does not exist or is not a regular non-symlink directory');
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
                if (!$info instanceof SplFileInfo || $info->isLink()) {
                    continue;
                }
                if (!$recursive && $info->getPath() !== $directory) {
                    continue;
                }
                $resolved = $info->getRealPath();
                if ($resolved === false) {
                    continue;
                }
                if (!isset($paths[$resolved]) && count($paths) >= $maxFiles) {
                    $errors[] = [
                        'path' => $requestedDirectory,
                        'error' => "file count exceeds --max-files ({$maxFiles})",
                    ];
                    break;
                }
                $paths[$resolved] = true;
            }
        } catch (Throwable $error) {
            $errors[] = ['path' => $requestedDirectory, 'error' => $error->getMessage()];
        }
    }

    $resolvedPaths = array_keys($paths);
    sort($resolvedPaths, SORT_STRING);
    usort(
        $errors,
        static fn (array $left, array $right): int => [$left['path'], $left['error']] <=> [$right['path'], $right['error']]
    );
    return ['paths' => $resolvedPaths, 'errors' => $errors];
}

/** @return array<int, string> */
function portabilityIssues(string $path, int $maxPathLength): array
{
    $name = basename($path);
    $issues = [];

    if (strpbrk($name, '<>:"/\\|?*') !== false) {
        $issues[] = 'windows_invalid_character';
    }
    if (preg_match('/[\x00-\x1F]/', $name) === 1) {
        $issues[] = 'control_character';
    }
    if ($name !== '' && in_array(substr($name, -1), ['.', ' '], true)) {
        $issues[] = 'trailing_space_or_dot';
    }
    $reservedBase = strtoupper((string) preg_replace('/\..*$/', '', $name));
    $reservedNames = [
        'CON',
        'PRN',
        'AUX',
        'NUL',
        'COM1',
        'COM2',
        'COM3',
        'COM4',
        'COM5',
        'COM6',
        'COM7',
        'COM8',
        'COM9',
        'LPT1',
        'LPT2',
        'LPT3',
        'LPT4',
        'LPT5',
        'LPT6',
        'LPT7',
        'LPT8',
        'LPT9',
    ];
    if (in_array($reservedBase, $reservedNames, true)) {
        $issues[] = 'windows_reserved_name';
    }
    if (strlen($name) > 255) {
        $issues[] = 'component_too_long';
    }
    if (strlen($path) > $maxPathLength) {
        $issues[] = 'path_too_long';
    }

    sort($issues, SORT_STRING);
    return $issues;
}

try {
    $options = parseArguments(array_slice($argv, 1));
    $deadline = microtime(true) + $options['timeout'];
    $discovered = discoverPaths(
        $options['files'],
        $options['directory'],
        $options['recursive'],
        $options['max_files'],
        $deadline
    );
    $errors = $discovered['errors'];
    $reports = [];
    $findings = [];
    $findingCount = 0;
    $findingPathCount = 0;
    $timedOut = false;

    foreach ($discovered['paths'] as $path) {
        try {
            checkDeadline($deadline);
            $issues = portabilityIssues($path, $options['max_path_length']);
            if ($issues === []) {
                continue;
            }
            $findingCount += count($issues);
            $findingPathCount++;
            if (count($findings) < $options['max_findings']) {
                $findings[] = [
                    'path' => $path,
                    'name' => basename($path),
                    'issues' => $issues,
                ];
            }
        } catch (Throwable $error) {
            if (str_contains(strtolower($error->getMessage()), 'timeout')) {
                $timedOut = true;
            }
            $errors[] = ['path' => $path, 'error' => $error->getMessage()];
        }
    }

    usort(
        $errors,
        static fn (array $left, array $right): int => [$left['path'], $left['error']] <=> [$right['path'], $right['error']]
    );
    usort(
        $findings,
        static fn (array $left, array $right): int => strcmp($left['path'], $right['path'])
    );
    $timedOut = $timedOut || microtime(true) > $deadline;
    $payload = [
        'checked_at' => gmdate('c'),
        'timeout_seconds' => $options['timeout'],
        'max_path_length' => $options['max_path_length'],
        'recursive' => $options['recursive'],
        'path_count' => count($discovered['paths']),
        'finding_path_count' => $findingPathCount,
        'finding_count' => $findingCount,
        'returned_finding_path_count' => count($findings),
        'findings_truncated' => $findingPathCount > count($findings),
        'timed_out' => $timedOut,
        'ok' => $errors === [] && !$timedOut && $findingCount === 0,
        'errors' => $errors,
        'findings' => $findings,
        'rules_note' => 'Findings use common Windows portability rules and a configurable path-length threshold; no files are changed.',
    ];
    echo json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR) . PHP_EOL;
    exit($payload['ok'] ? 0 : 1);
} catch (Throwable $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(2);
}
