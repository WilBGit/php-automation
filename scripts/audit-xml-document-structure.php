<?php

declare(strict_types=1);

function usage(): void
{
    fwrite(
        STDOUT,
        "Usage: php audit-xml-document-structure.php --file=document.xml [--file=other.xml] [--directory=xml] [--recursive] [--top=20] [--timeout=30]\n"
    );
}

function parseNonNegativeInteger(string $value, string $name): int
{
    if (preg_match('/^\\d+$/', $value) !== 1) {
        throw new InvalidArgumentException("{$name} must be a non-negative integer.");
    }
    return (int) $value;
}

/** @return array{files: array<int, string>, directory: ?string, recursive: bool, top: int, timeout: int} */
function parseArguments(array $arguments): array
{
    $files = [];
    $directory = null;
    $recursive = false;
    $top = 20;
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

    if ($files === [] && $directory === null) {
        throw new InvalidArgumentException('Supply at least one --file= or a --directory= value.');
    }
    if ($top < 1 || $top > 1000) {
        throw new InvalidArgumentException('--top must be between 1 and 1000.');
    }
    if ($timeout < 1 || $timeout > 300) {
        throw new InvalidArgumentException('--timeout must be between 1 and 300 seconds.');
    }

    return [
        'files' => $files,
        'directory' => $directory,
        'recursive' => $recursive,
        'top' => $top,
        'timeout' => $timeout,
    ];
}

function isXmlFile(string $path): bool
{
    return strtolower(pathinfo($path, PATHINFO_EXTENSION)) === 'xml';
}

function checkDeadline(float $deadline): void
{
    if (microtime(true) > $deadline) {
        throw new RuntimeException('XML scan exceeded the configured timeout.');
    }
}

/** @return array{files: array<int, string>, errors: array<int, array{path: string, error: string}>, timed_out: bool} */
function discoverXmlFiles(
    array $requestedFiles,
    ?string $requestedDirectory,
    bool $recursive,
    float $deadline
): array {
    $files = [];
    $errors = [];
    $timedOut = false;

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
                try {
                    checkDeadline($deadline);
                } catch (Throwable $error) {
                    $timedOut = true;
                    $errors[] = ['path' => $directory, 'error' => $error->getMessage()];
                    break;
                }
                if (!$info instanceof SplFileInfo || $info->isLink() || !$info->isFile()) {
                    continue;
                }
                if (!$recursive && $info->getPath() !== $directory) {
                    continue;
                }
                if (!isXmlFile($info->getFilename())) {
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
        static fn (array $left, array $right): int =>
            [$left['path'], $left['error']] <=> [$right['path'], $right['error']]
    );
    return ['files' => $paths, 'errors' => $errors, 'timed_out' => $timedOut];
}

/** @return array<string, mixed> */
function auditXmlFile(string $path, int $top, float $deadline): array
{
    libxml_clear_errors();
    libxml_use_internal_errors(true);
    $reader = new XMLReader();
    if ($reader->open($path, null, LIBXML_NONET) !== true) {
        $errors = libxml_get_errors();
        $message = $errors !== [] ? trim($errors[0]->message) : 'could not open XML document';
        libxml_clear_errors();
        throw new RuntimeException($message);
    }

    $elementCount = 0;
    $attributeCount = 0;
    $maxDepth = 0;
    $rootName = null;
    $elementNames = [];
    $timedOut = false;

    try {
        while (true) {
            checkDeadline($deadline);
            $hasNode = $reader->read();
            if (!$hasNode) {
                break;
            }
            if ($reader->nodeType !== XMLReader::ELEMENT) {
                continue;
            }

            $elementCount++;
            if ($elementCount > 1000000) {
                throw new RuntimeException('element count exceeded the safety limit of 1000000');
            }
            $name = (string) $reader->name;
            $rootName ??= $name;
            $elementNames[$name] = ($elementNames[$name] ?? 0) + 1;
            $attributeCount += $reader->attributeCount;
            $maxDepth = max($maxDepth, $reader->depth);
        }
    } catch (Throwable $error) {
        if (str_contains(strtolower($error->getMessage()), 'timeout')) {
            $timedOut = true;
        }
        throw $error;
    } finally {
        $reader->close();
    }

    $parseErrors = [];
    foreach (libxml_get_errors() as $error) {
        $parseErrors[] = [
            'line' => $error->line,
            'column' => $error->column,
            'message' => trim($error->message),
        ];
    }
    libxml_clear_errors();
    if ($parseErrors !== []) {
        throw new RuntimeException($parseErrors[0]['message']);
    }

    uksort(
        $elementNames,
        static function (string $left, string $right) use ($elementNames): int {
            $countComparison = $elementNames[$right] <=> $elementNames[$left];
            return $countComparison !== 0 ? $countComparison : strcmp($left, $right);
        }
    );
    $topElements = [];
    foreach (array_slice($elementNames, 0, $top, true) as $name => $count) {
        $topElements[] = ['name' => $name, 'count' => $count];
    }

    return [
        'path' => $path,
        'valid' => true,
        'root_element' => $rootName,
        'element_count' => $elementCount,
        'distinct_element_count' => count($elementNames),
        'attribute_count' => $attributeCount,
        'max_depth' => $maxDepth,
        'top_elements' => $topElements,
        'timed_out' => $timedOut,
    ];
}

try {
    $options = parseArguments(array_slice($argv, 1));
    if (!class_exists('XMLReader')) {
        throw new RuntimeException('The PHP XMLReader extension is required.');
    }

    $deadline = microtime(true) + $options['timeout'];
    $discovered = discoverXmlFiles(
        $options['files'],
        $options['directory'],
        $options['recursive'],
        $deadline
    );
    $errors = $discovered['errors'];
    $documents = [];

    foreach ($discovered['files'] as $path) {
        try {
            checkDeadline($deadline);
            $documents[] = auditXmlFile($path, $options['top'], $deadline);
        } catch (Throwable $error) {
            $errors[] = ['path' => $path, 'error' => $error->getMessage()];
        }
    }

    usort($documents, static fn (array $left, array $right): int => strcmp($left['path'], $right['path']));
    usort(
        $errors,
        static fn (array $left, array $right): int =>
            [$left['path'], $left['error']] <=> [$right['path'], $right['error']]
    );
    $timedOut = $discovered['timed_out'] || microtime(true) > $deadline;
    $payload = [
        'checked_at' => gmdate('c'),
        'timeout_seconds' => $options['timeout'],
        'recursive' => $options['recursive'],
        'file_count' => count($discovered['files']),
        'document_count' => count($documents),
        'valid_document_count' => count(array_filter($documents, static fn (array $item): bool => $item['valid'])),
        'timed_out' => $timedOut,
        'errors' => $errors,
        'documents' => $documents,
        'values_note' => 'Element and attribute values are not emitted; only structural metadata is reported.',
    ];
    echo json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . PHP_EOL;
    exit($timedOut || $errors !== [] ? 1 : 0);
} catch (Throwable $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(2);
}