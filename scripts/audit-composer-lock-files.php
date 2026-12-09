<?php

declare(strict_types=1);

function usage(): void
{
    fwrite(
        STDOUT,
        "Usage: php audit-composer-lock-files.php --file=composer.lock [--file=other.lock] [--directory=project] [--recursive] [--top=20] [--max-bytes=10000000] [--timeout=30]\n"
    );
}

function parsePositiveInteger(string $value, string $name): int
{
    if (preg_match('/^\\d+$/', $value) !== 1 || (int) $value < 1) {
        throw new InvalidArgumentException("{$name} must be a positive integer.");
    }
    return (int) $value;
}

/** @return array{files: array<int, string>, directory: ?string, recursive: bool, top: int, max_bytes: int, timeout: int} */
function parseArguments(array $arguments): array
{
    $files = [];
    $directory = null;
    $recursive = false;
    $top = 20;
    $maxBytes = 10_000_000;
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
        } elseif (str_starts_with($argument, '--top=')) {
            $top = parsePositiveInteger(substr($argument, 6), '--top');
        } elseif (str_starts_with($argument, '--max-bytes=')) {
            $maxBytes = parsePositiveInteger(substr($argument, 12), '--max-bytes');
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
    if ($top > 1000) {
        throw new InvalidArgumentException('--top must be between 1 and 1000.');
    }
    if ($maxBytes > 100_000_000) {
        throw new InvalidArgumentException('--max-bytes must be between 1 and 100000000.');
    }
    if ($timeout > 300) {
        throw new InvalidArgumentException('--timeout must be between 1 and 300 seconds.');
    }

    return [
        'files' => $files,
        'directory' => $directory,
        'recursive' => $recursive,
        'top' => $top,
        'max_bytes' => $maxBytes,
        'timeout' => $timeout,
    ];
}

function checkDeadline(float $deadline): void
{
    if (microtime(true) > $deadline) {
        throw new RuntimeException('Composer lock scan exceeded the configured timeout.');
    }
}

/** @return array{files: array<int, string>, errors: array<int, array{path: string, error: string}>} */
function discoverComposerFiles(array $requestedFiles, ?string $requestedDirectory, bool $recursive, float $deadline): array
{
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
                if ($info->getFilename() !== 'composer.lock') {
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

function sortCounterMap(array $counts): array
{
    uksort($counts, static function (string $left, string $right) use ($counts): int {
        $countComparison = $counts[$right] <=> $counts[$left];
        return $countComparison !== 0 ? $countComparison : strcmp($left, $right);
    });
    return $counts;
}

/** @return array<string, mixed> */
function auditComposerLock(string $path, int $top, int $maxBytes, float $deadline): array
{
    checkDeadline($deadline);
    $size = filesize($path);
    if ($size === false) {
        throw new RuntimeException('could not determine file size');
    }
    if ($size > $maxBytes) {
        throw new RuntimeException("file exceeds --max-bytes ({$maxBytes})");
    }

    $contents = file_get_contents($path);
    if ($contents === false) {
        throw new RuntimeException('could not read file');
    }
    checkDeadline($deadline);

    try {
        $document = json_decode($contents, true, 512, JSON_THROW_ON_ERROR);
    } catch (JsonException $error) {
        throw new RuntimeException('invalid JSON: ' . $error->getMessage(), 0, $error);
    }
    if (!is_array($document) || array_is_list($document)) {
        throw new RuntimeException('Composer lock must contain a JSON object');
    }

    $findings = [];
    $findingCount = 0;
    $addFinding = static function (array $finding) use (&$findings, &$findingCount, $top): void {
        $findingCount++;
        if (count($findings) < $top) {
            $findings[] = $finding;
        }
    };
    $sections = [
        'packages' => 'production',
        'packages-dev' => 'development',
    ];
    $globalNames = [];
    $sectionCounts = [];
    $typeCounts = [];
    $invalidEntryCount = 0;
    $distCount = 0;
    $autoloadCount = 0;
    $totalPackages = 0;

    foreach ($sections as $section => $sectionLabel) {
        checkDeadline($deadline);
        $packages = $document[$section] ?? [];
        if (!is_array($packages) || !array_is_list($packages)) {
            $addFinding([
                'issue' => 'section_not_array',
                'section' => $section,
            ]);
            continue;
        }

        $sectionCounts[$sectionLabel] = count($packages);
        foreach ($packages as $index => $package) {
            checkDeadline($deadline);
            $totalPackages++;
            if (!is_array($package) || array_is_list($package)) {
                $invalidEntryCount++;
                $addFinding([
                    'issue' => 'invalid_package_entry',
                    'section' => $section,
                    'index' => $index,
                    'reason' => 'package entry must be a JSON object',
                ]);
                continue;
            }

            $name = $package['name'] ?? null;
            $version = $package['version'] ?? null;
            if (!is_string($name) || preg_match('/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/', $name) !== 1) {
                $invalidEntryCount++;
                $addFinding([
                    'issue' => 'invalid_package_name',
                    'section' => $section,
                    'index' => $index,
                ]);
            }
            if (!is_string($version) || trim($version) === '') {
                $invalidEntryCount++;
                $addFinding([
                    'issue' => 'missing_package_version',
                    'section' => $section,
                    'index' => $index,
                ]);
            }

            if (is_string($name) && $name !== '') {
                $normalizedName = strtolower($name);
                if (isset($globalNames[$normalizedName])) {
                    $addFinding([
                        'issue' => 'duplicate_package_name',
                        'name' => $name,
                        'first_section' => $globalNames[$normalizedName]['section'],
                        'section' => $section,
                    ]);
                }
                $globalNames[$normalizedName] = ['section' => $section];
            }

            $type = $package['type'] ?? 'library';
            if (!is_string($type) || trim($type) === '') {
                $type = 'library';
            }
            $typeCounts[$sectionLabel][$type] = ($typeCounts[$sectionLabel][$type] ?? 0) + 1;
            if (isset($package['dist']) && is_array($package['dist'])) {
                $distCount++;
            }
            if (isset($package['autoload']) || isset($package['autoload-dev'])) {
                $autoloadCount++;
            }
        }
    }

    usort(
        $findings,
        static fn (array $left, array $right): int => json_encode($left, JSON_UNESCAPED_SLASHES) <=> json_encode($right, JSON_UNESCAPED_SLASHES)
    );
    foreach ($typeCounts as $section => $counts) {
        $typeCounts[$section] = sortCounterMap($counts);
    }

    $contentHashPresent = isset($document['content-hash']) && is_string($document['content-hash']) && trim($document['content-hash']) !== '';
    $packageHashPresent = isset($document['plugin-api-version']) && is_string($document['plugin-api-version']);

    return [
        'path' => $path,
        'valid_json' => true,
        'content_hash_present' => $contentHashPresent,
        'plugin_api_version_present' => $packageHashPresent,
        'package_count' => $totalPackages,
        'section_counts' => $sectionCounts,
        'package_type_counts' => $typeCounts,
        'packages_with_dist_count' => $distCount,
        'packages_with_autoload_count' => $autoloadCount,
        'invalid_entry_count' => $invalidEntryCount,
        'finding_count' => $findingCount,
        'findings' => array_slice($findings, 0, $top),
    ];
}

try {
    $options = parseArguments(array_slice($argv, 1));
    $deadline = microtime(true) + $options['timeout'];
    $discovered = discoverComposerFiles(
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
            $reports[] = auditComposerLock($path, $options['top'], $options['max_bytes'], $deadline);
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
    $timedOut = $timedOut || microtime(true) > $deadline;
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
        'values_note' => 'Package versions and dependency constraints are not emitted; only lock-file structure and counts are reported.',
    ];
    echo json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . PHP_EOL;
    exit($payload['ok'] ? 0 : 1);
} catch (Throwable $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(2);
}
