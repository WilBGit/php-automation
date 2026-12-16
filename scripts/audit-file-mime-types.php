<?php

declare(strict_types=1);

/**
 * Compare a focused set of common file extensions with detected MIME types.
 * This is a read-only heuristic, not proof that a file is safe. Symbolic links
 * are skipped, the scan is bounded, and file contents are never emitted.
 *
 * Usage: php scripts/audit-file-mime-types.php --directory=./uploads --recursive
 */
const MIME_EXPECTATIONS = [
    'csv' => ['text/plain', 'text/csv'],
    'gif' => ['image/gif'],
    'htm' => ['text/html'],
    'html' => ['text/html'],
    'jpeg' => ['image/jpeg'],
    'jpg' => ['image/jpeg'],
    'json' => ['application/json'],
    'pdf' => ['application/pdf'],
    'png' => ['image/png'],
    'txt' => ['text/plain'],
    'xml' => ['application/xml', 'text/xml'],
    'zip' => ['application/zip', 'application/x-zip'],
];
const MAX_FILE_BYTES = 100_000_000;

function parseArguments(array $arguments): array
{
    $files = [];
    $directory = null;
    $recursive = false;
    $maxFiles = 1000;
    $timeout = 30;
    foreach ($arguments as $argument) {
        if (str_starts_with($argument, '--file=')) {
            $files[] = substr($argument, 7);
        } elseif (str_starts_with($argument, '--directory=')) {
            $directory = substr($argument, 12);
        } elseif ($argument === '--recursive') {
            $recursive = true;
        } elseif (str_starts_with($argument, '--max-files=')) {
            $maxFiles = filter_var(substr($argument, 12), FILTER_VALIDATE_INT);
        } elseif (str_starts_with($argument, '--timeout=')) {
            $timeout = filter_var(substr($argument, 10), FILTER_VALIDATE_INT);
        } elseif (in_array($argument, ['--help', '-h'], true)) {
            echo "Usage: php audit-file-mime-types.php (--file=PATH ... | --directory=DIR) [--recursive] [--max-files=1000] [--timeout=30]\n";
            exit(0);
        } else {
            throw new InvalidArgumentException("Unknown argument: {$argument}");
        }
    }
    if ($files === [] && ($directory === null || $directory === '')) {
        throw new InvalidArgumentException('Supply at least one --file= or --directory= path.');
    }
    if ($maxFiles === false || $maxFiles < 1 || $maxFiles > 10000) {
        throw new InvalidArgumentException('--max-files must be between 1 and 10000.');
    }
    if ($timeout === false || $timeout < 1 || $timeout > 300) {
        throw new InvalidArgumentException('--timeout must be between 1 and 300 seconds.');
    }
    return compact('files', 'directory', 'recursive', 'maxFiles', 'timeout');
}

function discoverFiles(array $options, float $deadline): array
{
    $files = [];
    $errors = [];
    foreach ($options['files'] as $requested) {
        if (microtime(true) > $deadline) {
            throw new RuntimeException('file discovery exceeded the configured timeout');
        }
        $path = realpath($requested);
        if ($path === false || !is_file($path) || is_link($requested)) {
            $errors[] = ['path' => $requested, 'error' => 'not a regular non-symlink file'];
        } elseif (isset(MIME_EXPECTATIONS[strtolower(pathinfo($path, PATHINFO_EXTENSION))])) {
            $files[$path] = true;
        }
    }
    if ($options['directory'] !== null) {
        $root = realpath($options['directory']);
        if ($root === false || !is_dir($root) || is_link($options['directory'])) {
            $errors[] = ['path' => $options['directory'], 'error' => 'not a regular non-symlink directory'];
        } else {
            $iterator = $options['recursive']
                ? new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS))
                : new FilesystemIterator($root, FilesystemIterator::SKIP_DOTS);
            foreach ($iterator as $info) {
                if (microtime(true) > $deadline) {
                    throw new RuntimeException('file discovery exceeded the configured timeout');
                }
                if (!$info instanceof SplFileInfo || $info->isLink() || !$info->isFile()) {
                    continue;
                }
                if (!$options['recursive'] && $info->getPath() !== $root) {
                    continue;
                }
                if (isset(MIME_EXPECTATIONS[strtolower($info->getExtension())])) {
                    $resolved = $info->getRealPath();
                    if ($resolved !== false) {
                        $files[$resolved] = true;
                    }
                    if (count($files) > $options['maxFiles']) {
                        $errors[] = ['path' => $root, 'error' => 'file count exceeds --max-files'];
                        break;
                    }
                }
            }
        }
    }
    ksort($files, SORT_STRING);
    return ['files' => array_slice(array_keys($files), 0, $options['maxFiles']), 'errors' => $errors];
}

function inspectFile(string $path, finfo $detector): array
{
    $extension = strtolower(pathinfo($path, PATHINFO_EXTENSION));
    $size = filesize($path);
    if ($size === false || $size > MAX_FILE_BYTES) {
        throw new RuntimeException('file cannot be sized or exceeds the 100 MB limit');
    }
    $mime = finfo_file($detector, $path, FILEINFO_MIME_TYPE);
    if ($mime === false) {
        throw new RuntimeException('MIME type detection failed');
    }
    $expected = MIME_EXPECTATIONS[$extension];
    return [
        'path' => $path,
        'extension' => $extension,
        'detected_mime' => strtolower($mime),
        'expected_mimes' => $expected,
        'matches' => in_array(strtolower($mime), $expected, true),
    ];
}

try {
    if (PHP_SAPI !== 'cli') {
        throw new InvalidArgumentException('CLI only.');
    }
    if (!class_exists('finfo')) {
        throw new RuntimeException('The PHP fileinfo extension is required.');
    }
    $options = parseArguments(array_slice($argv, 1));
    $deadline = microtime(true) + $options['timeout'];
    $discovered = discoverFiles($options, $deadline);
    $detector = new finfo(FILEINFO_MIME_TYPE);
    $findings = [];
    $errors = $discovered['errors'];
    $checkedCount = 0;
    $mismatchCount = 0;
    $timedOut = false;
    foreach ($discovered['files'] as $path) {
        if (microtime(true) > $deadline) {
            $timedOut = true;
            break;
        }
        try {
            $row = inspectFile($path, $detector);
            $checkedCount++;
            if (!$row['matches']) {
                $mismatchCount++;
                if (count($findings) < 1000) {
                    $findings[] = $row;
                }
            }
        } catch (Throwable $error) {
            $errors[] = ['path' => $path, 'error' => $error->getMessage()];
        }
    }
    $timedOut = $timedOut || microtime(true) > $deadline;
    $payload = [
        'checked_at' => gmdate('c'),
        'timeout_seconds' => $options['timeout'],
        'file_count' => $checkedCount,
        'mismatch_count' => $mismatchCount,
        'returned_finding_count' => count($findings),
        'timed_out' => $timedOut,
        'ok' => $errors === [] && !$timedOut && $mismatchCount === 0,
        'errors' => $errors,
        'findings' => $findings,
        'note' => 'MIME detection is heuristic and is not a malware or safety assessment; unsupported extensions are skipped.',
    ];
    echo json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), PHP_EOL;
    exit($payload['ok'] ? 0 : 1);
} catch (Throwable $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(2);
}