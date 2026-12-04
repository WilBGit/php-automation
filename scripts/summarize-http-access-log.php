<?php

declare(strict_types=1);

function usage(): void
{
    fwrite(STDOUT, "Usage: php summarize-http-access-log.php --file=access.log [--top=20] [--timeout=30] [--max-errors=20]\n");
}

function parseNonNegativeInteger(string $value, string $name): int
{
    if (preg_match('/^\\d+$/', $value) !== 1) {
        throw new InvalidArgumentException("{$name} must be a non-negative integer.");
    }
    return (int) $value;
}

/** @return array{file: string, top: int, timeout: int, max_errors: int} */
function parseArguments(array $arguments): array
{
    $file = null;
    $top = 20;
    $timeout = 30;
    $maxErrors = 20;

    foreach ($arguments as $argument) {
        if (str_starts_with($argument, '--file=')) {
            $file = substr($argument, 7);
        } elseif (str_starts_with($argument, '--top=')) {
            $top = parseNonNegativeInteger(substr($argument, 6), '--top');
        } elseif (str_starts_with($argument, '--timeout=')) {
            $timeout = parseNonNegativeInteger(substr($argument, 10), '--timeout');
        } elseif (str_starts_with($argument, '--max-errors=')) {
            $maxErrors = parseNonNegativeInteger(substr($argument, 13), '--max-errors');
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
    if ($top < 1 || $top > 1000) {
        throw new InvalidArgumentException('--top must be between 1 and 1000.');
    }
    if ($timeout < 1 || $timeout > 300) {
        throw new InvalidArgumentException('--timeout must be between 1 and 300 seconds.');
    }
    if ($maxErrors > 1000) {
        throw new InvalidArgumentException('--max-errors must be between 0 and 1000.');
    }

    return [
        'file' => $file,
        'top' => $top,
        'timeout' => $timeout,
        'max_errors' => $maxErrors,
    ];
}

/** @return array{method: string, path: string, status: int, bytes: ?int}|null */
function parseAccessLogLine(string $line): ?array
{
    $matched = preg_match(
        '/^\S+\s+\S+\s+\S+\s+\[[^\]]+\]\s+"([^"]*)"\s+(\d{3})\s+(\S+)(?:\s|$)/',
        $line,
        $matches
    );
    if ($matched !== 1) {
        return null;
    }

    $requestParts = preg_split('/\s+/', trim($matches[1]), 3);
    if ($requestParts === false || count($requestParts) < 2) {
        return null;
    }
    $method = strtoupper($requestParts[0]);
    if (preg_match('/^[A-Z]+$/', $method) !== 1) {
        return null;
    }

    $target = $requestParts[1];
    $path = explode('?', $target, 2)[0];
    $path = explode('#', $path, 2)[0];
    if ($path === '') {
        $path = '/';
    }

    $bytes = null;
    if ($matches[3] !== '-') {
        if (ctype_digit($matches[3])) {
            $bytes = (int) $matches[3];
        } else {
            return null;
        }
    }

    return [
        'method' => $method,
        'path' => $path,
        'status' => (int) $matches[2],
        'bytes' => $bytes,
    ];
}

function sortCounterMap(array $counts): array
{
    uksort($counts, static function ($left, $right) use ($counts): int {
        $countComparison = $counts[$right] <=> $counts[$left];
        return $countComparison !== 0
            ? $countComparison
            : strcmp((string) $left, (string) $right);
    });
    return $counts;
}

/** @return array<string, mixed> */
function summarizeAccessLog(string $file, int $top, int $timeout, int $maxErrors): array
{
    $handle = fopen($file, 'rb');
    if ($handle === false) {
        throw new RuntimeException("Could not open access log: {$file}");
    }

    $deadline = microtime(true) + $timeout;
    $lineNumber = 0;
    $requestCount = 0;
    $malformedCount = 0;
    $timedOut = false;
    $statusCounts = [];
    $statusClassCounts = [];
    $methodCounts = [];
    $pathCounts = [];
    $responseBytes = 0;
    $bytesKnownCount = 0;
    $malformedLines = [];

    while (($line = fgets($handle)) !== false) {
        if (microtime(true) > $deadline) {
            $timedOut = true;
            break;
        }
        $lineNumber++;
        $parsed = parseAccessLogLine($line);
        if ($parsed === null) {
            $malformedCount++;
            if (count($malformedLines) < $maxErrors) {
                $malformedLines[] = [
                    'line' => $lineNumber,
                    'error' => 'line does not match the expected access-log format',
                ];
            }
            continue;
        }

        $requestCount++;
        $statusKey = (string) $parsed['status'];
        $classKey = intdiv($parsed['status'], 100) . 'xx';
        $method = $parsed['method'];
        $path = $parsed['path'];
        $statusCounts[$statusKey] = ($statusCounts[$statusKey] ?? 0) + 1;
        $statusClassCounts[$classKey] = ($statusClassCounts[$classKey] ?? 0) + 1;
        $methodCounts[$method] = ($methodCounts[$method] ?? 0) + 1;
        $pathCounts[$path] = ($pathCounts[$path] ?? 0) + 1;
        if ($parsed['bytes'] !== null) {
            $responseBytes += $parsed['bytes'];
            $bytesKnownCount++;
        }
    }
    fclose($handle);

    uksort($pathCounts, static function ($left, $right) use ($pathCounts): int {
        $countComparison = $pathCounts[$right] <=> $pathCounts[$left];
        return $countComparison !== 0
            ? $countComparison
            : strcmp((string) $left, (string) $right);
    });
    $topPaths = [];
    foreach (array_slice($pathCounts, 0, $top, true) as $path => $count) {
        $topPaths[] = ['path' => $path, 'request_count' => $count];
    }

    return [
        'file' => realpath($file) ?: $file,
        'timeout_seconds' => $timeout,
        'line_count' => $lineNumber,
        'request_count' => $requestCount,
        'malformed_count' => $malformedCount,
        'timed_out' => $timedOut,
        'status_counts' => sortCounterMap($statusCounts),
        'status_class_counts' => sortCounterMap($statusClassCounts),
        'method_counts' => sortCounterMap($methodCounts),
        'top_paths' => $topPaths,
        'response_bytes' => $responseBytes,
        'bytes_known_count' => $bytesKnownCount,
        'malformed_lines' => $malformedLines,
    ];
}

try {
    $options = parseArguments(array_slice($argv, 1));
    $file = realpath($options['file']);
    if ($file === false || !is_file($file)) {
        throw new RuntimeException("Access log does not exist: {$options['file']}");
    }

    $summary = summarizeAccessLog(
        $file,
        $options['top'],
        $options['timeout'],
        $options['max_errors']
    );
    echo json_encode($summary, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . PHP_EOL;
    exit($summary['timed_out'] || $summary['malformed_count'] > 0 ? 1 : 0);
} catch (Throwable $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(2);
}
