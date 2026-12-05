<?php

declare(strict_types=1);

function usage(): void
{
    fwrite(
        STDOUT,
        "Usage: php summarize-git-commits.php --repository=path [--since=YYYY-MM-DD] [--until=YYYY-MM-DD] [--top=20] [--timeout=30]\n"
    );
}

function parseNonNegativeInteger(string $value, string $name): int
{
    if (preg_match('/^\d+$/', $value) !== 1) {
        throw new InvalidArgumentException("{$name} must be a non-negative integer.");
    }
    return (int) $value;
}

function parseDateOption(?string $value, string $name): ?string
{
    if ($value === null) {
        return null;
    }
    if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $value) !== 1) {
        throw new InvalidArgumentException("{$name} must use YYYY-MM-DD format.");
    }
    $date = DateTimeImmutable::createFromFormat('!Y-m-d', $value);
    $errors = DateTimeImmutable::getLastErrors();
    if (
        $date === false
        || ($errors !== false && ($errors['warning_count'] > 0 || $errors['error_count'] > 0))
        || $date->format('Y-m-d') !== $value
    ) {
        throw new InvalidArgumentException("{$name} is not a valid calendar date.");
    }
    return $value;
}

/** @return array{repository: string, since: ?string, until: ?string, top: int, timeout: int} */
function parseArguments(array $arguments): array
{
    $repository = null;
    $since = null;
    $until = null;
    $top = 20;
    $timeout = 30;

    foreach ($arguments as $argument) {
        if (str_starts_with($argument, '--repository=')) {
            $repository = substr($argument, 13);
        } elseif (str_starts_with($argument, '--since=')) {
            $since = substr($argument, 8);
        } elseif (str_starts_with($argument, '--until=')) {
            $until = substr($argument, 8);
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

    if ($repository === null || $repository === '') {
        throw new InvalidArgumentException('A --repository= value is required.');
    }
    if ($top < 1 || $top > 1000) {
        throw new InvalidArgumentException('--top must be between 1 and 1000.');
    }
    if ($timeout < 1 || $timeout > 300) {
        throw new InvalidArgumentException('--timeout must be between 1 and 300 seconds.');
    }

    return [
        'repository' => $repository,
        'since' => parseDateOption($since, '--since'),
        'until' => parseDateOption($until, '--until'),
        'top' => $top,
        'timeout' => $timeout,
    ];
}

/** @return array{exit_code: int, stdout: string, stderr: string} */
function runCommand(array $command, int $timeout): array
{
    $descriptors = [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];
    $process = proc_open($command, $descriptors, $pipes);
    if (!is_resource($process)) {
        throw new RuntimeException('Could not start the Git process.');
    }

    fclose($pipes[0]);
    stream_set_blocking($pipes[1], false);
    stream_set_blocking($pipes[2], false);
    $stdout = '';
    $stderr = '';
    $deadline = microtime(true) + $timeout;
    $exitCode = null;

    while (true) {
        $stdout .= stream_get_contents($pipes[1]) ?: '';
        $stderr .= stream_get_contents($pipes[2]) ?: '';
        $status = proc_get_status($process);
        if (!$status['running']) {
            $exitCode = (int) $status['exitcode'];
            break;
        }
        if (microtime(true) > $deadline) {
            proc_terminate($process);
            fclose($pipes[1]);
            fclose($pipes[2]);
            proc_close($process);
            throw new RuntimeException("Git command timed out after {$timeout} seconds.");
        }
        usleep(10000);
    }

    $stdout .= stream_get_contents($pipes[1]) ?: '';
    $stderr .= stream_get_contents($pipes[2]) ?: '';
    fclose($pipes[1]);
    fclose($pipes[2]);
    $closeCode = proc_close($process);
    if ($exitCode === null || $exitCode < 0) {
        $exitCode = $closeCode;
    }

    return ['exit_code' => $exitCode, 'stdout' => $stdout, 'stderr' => $stderr];
}

function commandError(array $result, string $fallback): string
{
    $message = trim($result['stderr']) !== '' ? trim($result['stderr']) : trim($result['stdout']);
    return $message !== '' ? $message : $fallback;
}

/** @return array{commits: array<int, array<string, mixed>>, authors: array<string, int>, additions: int, deletions: int, files: int} */
function parseGitLog(string $output): array
{
    $commits = [];
    $authors = [];
    $totalAdditions = 0;
    $totalDeletions = 0;
    $totalFiles = 0;

    foreach (explode("\x1e", $output) as $record) {
        $record = ltrim($record, "\r\n");
        if ($record === '') {
            continue;
        }
        $lines = preg_split('/\R/', $record);
        if ($lines === false || $lines === []) {
            continue;
        }
        $header = array_shift($lines);
        $parts = explode("\x1f", (string) $header, 4);
        if (count($parts) !== 4) {
            continue;
        }
        [$hash, $date, $author, $subject] = $parts;
        $additions = 0;
        $deletions = 0;
        $filesChanged = 0;
        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            if (preg_match('/^(\d+|-)\s+(\d+|-)\s+(.+)$/', $line, $matches) !== 1) {
                continue;
            }
            $filesChanged++;
            if ($matches[1] !== '-') {
                $additions += (int) $matches[1];
            }
            if ($matches[2] !== '-') {
                $deletions += (int) $matches[2];
            }
        }

        $commits[] = [
            'commit' => $hash,
            'date' => $date,
            'author' => $author,
            'subject' => $subject,
            'files_changed' => $filesChanged,
            'additions' => $additions,
            'deletions' => $deletions,
        ];
        $authors[$author] = ($authors[$author] ?? 0) + 1;
        $totalAdditions += $additions;
        $totalDeletions += $deletions;
        $totalFiles += $filesChanged;
    }

    return [
        'commits' => $commits,
        'authors' => sortCounterMap($authors),
        'additions' => $totalAdditions,
        'deletions' => $totalDeletions,
        'files' => $totalFiles,
    ];
}

function sortCounterMap(array $counts): array
{
    uksort($counts, static function (string $left, string $right) use ($counts): int {
        $countComparison = $counts[$right] <=> $counts[$left];
        return $countComparison !== 0 ? $countComparison : strcmp($left, $right);
    });
    return $counts;
}

try {
    $options = parseArguments(array_slice($argv, 1));
    $repository = realpath($options['repository']);
    if ($repository === false || !is_dir($repository)) {
        throw new RuntimeException("Git repository directory does not exist: {$options['repository']}");
    }

    $probe = runCommand(['git', '-C', $repository, 'rev-parse', '--show-toplevel'], $options['timeout']);
    if ($probe['exit_code'] !== 0) {
        throw new RuntimeException(commandError($probe, 'The directory is not a Git repository.'));
    }
    $gitRoot = realpath(trim($probe['stdout'])) ?: $repository;

    $command = [
        'git',
        '-C',
        $gitRoot,
        'log',
        '--no-color',
        '--date=iso-strict',
        '--format=%x1e%H%x1f%aI%x1f%an%x1f%s',
        '--numstat',
        '--max-count=' . $options['top'],
    ];
    if ($options['since'] !== null) {
        $command[] = '--since=' . $options['since'];
    }
    if ($options['until'] !== null) {
        $command[] = '--until=' . $options['until'];
    }
    $command[] = '--';

    $result = runCommand($command, $options['timeout']);
    if ($result['exit_code'] !== 0) {
        throw new RuntimeException(commandError($result, 'Git log failed.'));
    }

    $parsed = parseGitLog($result['stdout']);
    $payload = [
        'repository' => $gitRoot,
        'since' => $options['since'],
        'until' => $options['until'],
        'top' => $options['top'],
        'timeout_seconds' => $options['timeout'],
        'commit_count' => count($parsed['commits']),
        'total_files_changed' => $parsed['files'],
        'total_additions' => $parsed['additions'],
        'total_deletions' => $parsed['deletions'],
        'authors' => $parsed['authors'],
        'commits' => $parsed['commits'],
    ];
    echo json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . PHP_EOL;
    exit(0);
} catch (Throwable $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(2);
}
