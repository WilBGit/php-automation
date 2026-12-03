<?php

declare(strict_types=1);

function usage(): void
{
    fwrite(STDOUT, "Usage: php find-large-files.php --directory=path [--min-size=104857600] [--top=20] [--timeout=30]\n");
}

function parseNonNegativeInteger(string $value, string $name): int
{
    if (preg_match('/^\\d+$/', $value) !== 1) {
        throw new InvalidArgumentException("{$name} must be a non-negative integer.");
    }
    return (int) $value;
}

/** @return array{directory: string, min_size: int, top: int, timeout: int} */
function parseArguments(array $arguments): array
{
    $directory = null;
    $minSize = 104857600;
    $top = 20;
    $timeout = 30;

    foreach ($arguments as $argument) {
        if (str_starts_with($argument, '--directory=')) {
            $directory = substr($argument, 12);
        } elseif (str_starts_with($argument, '--min-size=')) {
            $minSize = parseNonNegativeInteger(substr($argument, 11), '--min-size');
        } elseif (str_starts_with($argument, '--top=')) {
            $top = parseNonNegativeInteger(substr($argument, 6), '--top');
        } elseif (str_starts_with($argument, '--timeout=')) {
            $timeout = parseNonNegativeInteger(substr($argument, 10), '--timeout');
        } elseif ($argument === '--help' || $argument === '-h') {
            usage();
            exit(0);
        } else {
            throw new InvalidArgumentException("Unknown argument: {$argument}");
        }
    }

    if ($directory === null || $directory === '') {
        throw new InvalidArgumentException('A --directory= value is required.');
    }
    if ($top < 1 || $top > 1000) {
        throw new InvalidArgumentException('--top must be between 1 and 1000.');
    }
    if ($timeout < 1 || $timeout > 300) {
        throw new InvalidArgumentException('--timeout must be between 1 and 300 seconds.');
    }

    return [
        'directory' => $directory,
        'min_size' => $minSize,
        'top' => $top,
        'timeout' => $timeout,
    ];
}

/** @return array{scanned_file_count: int, matching_files: array<int, array{path: string, size_bytes: int}>, errors: array<int, array{path: string, error: string}>, timed_out: bool} */
function scanDirectory(string $directory, int $minimumSize, int $top, int $timeout): array
{
    $deadline = microtime(true) + $timeout;
    $pending = [$directory];
    $scannedFileCount = 0;
    $matchingFiles = [];
    $errors = [];
    $timedOut = false;

    while ($pending !== []) {
        if (microtime(true) > $deadline) {
            $timedOut = true;
            break;
        }
        $current = array_pop($pending);
        try {
            $iterator = new FilesystemIterator(
                $current,
                FilesystemIterator::SKIP_DOTS | FilesystemIterator::CURRENT_AS_FILEINFO
            );
            foreach ($iterator as $info) {
                if (microtime(true) > $deadline) {
                    $timedOut = true;
                    break;
                }

                try {
                    if ($info->isLink()) {
                        continue;
                    }
                    $path = $info->getPathname();
                    if ($info->isDir()) {
                        $pending[] = $path;
                        continue;
                    }
                    if (!$info->isFile()) {
                        continue;
                    }

                    $scannedFileCount++;
                    $size = $info->getSize();
                    if ($size >= $minimumSize) {
                        $matchingFiles[] = ['path' => $path, 'size_bytes' => $size];
                    }
                } catch (Throwable $error) {
                    $errors[] = [
                        'path' => $info->getPathname(),
                        'error' => $error->getMessage(),
                    ];
                }
            }
        } catch (Throwable $error) {
            $errors[] = ['path' => $current, 'error' => $error->getMessage()];
        }

        if ($timedOut) {
            break;
        }
    }

    usort(
        $matchingFiles,
        static fn (array $left, array $right): int =>
            ($right['size_bytes'] <=> $left['size_bytes']) ?: strcmp($left['path'], $right['path'])
    );
    usort(
        $errors,
        static fn (array $left, array $right): int =>
            [$left['path'], $left['error']] <=> [$right['path'], $right['error']]
    );

    return [
        'scanned_file_count' => $scannedFileCount,
        'matching_files' => array_slice($matchingFiles, 0, $top),
        'errors' => $errors,
        'timed_out' => $timedOut,
    ];
}

try {
    $options = parseArguments(array_slice($argv, 1));
    $directory = realpath($options['directory']);
    if ($directory === false || !is_dir($directory)) {
        throw new RuntimeException("Directory does not exist: {$options['directory']}");
    }

    $scan = scanDirectory(
        $directory,
        $options['min_size'],
        $options['top'],
        $options['timeout']
    );
    $payload = [
        'directory' => $directory,
        'minimum_size_bytes' => $options['min_size'],
        'top' => $options['top'],
        'timeout_seconds' => $options['timeout'],
        'scanned_file_count' => $scan['scanned_file_count'],
        'matching_file_count' => count($scan['matching_files']),
        'timed_out' => $scan['timed_out'],
        'files' => $scan['matching_files'],
        'errors' => $scan['errors'],
    ];
    echo json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL;
    exit($payload['timed_out'] || $payload['errors'] !== [] ? 1 : 0);
} catch (Throwable $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(2);
}