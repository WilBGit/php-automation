<?php

declare(strict_types=1);

function usage(): void
{
    fwrite(
        STDOUT,
        "Usage: php audit-tls-certificate-expiry.php --file=certificate.pem [--file=other.crt] [--directory=certs] [--recursive] [--days=30] [--timeout=30]\n"
    );
}

function parseNonNegativeInteger(string $value, string $name): int
{
    if (preg_match('/^\\d+$/', $value) !== 1) {
        throw new InvalidArgumentException("{$name} must be a non-negative integer.");
    }
    return (int) $value;
}

/** @return array{files: array<int, string>, directory: ?string, recursive: bool, days: int, timeout: int} */
function parseArguments(array $arguments): array
{
    $files = [];
    $directory = null;
    $recursive = false;
    $days = 30;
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
        } elseif (str_starts_with($argument, '--days=')) {
            $days = parseNonNegativeInteger(substr($argument, 7), '--days');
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
    if ($days > 3650) {
        throw new InvalidArgumentException('--days must be between 0 and 3650.');
    }
    if ($timeout < 1 || $timeout > 300) {
        throw new InvalidArgumentException('--timeout must be between 1 and 300 seconds.');
    }

    return [
        'files' => $files,
        'directory' => $directory,
        'recursive' => $recursive,
        'days' => $days,
        'timeout' => $timeout,
    ];
}

function checkDeadline(float $deadline): void
{
    if (microtime(true) > $deadline) {
        throw new RuntimeException('certificate scan exceeded the configured timeout.');
    }
}

function isCertificateExtension(string $path): bool
{
    return in_array(strtolower(pathinfo($path, PATHINFO_EXTENSION)), ['pem', 'crt', 'cer', 'der'], true);
}

/** @return array{files: array<int, string>, errors: array<int, array{path: string, error: string}>, timed_out: bool} */
function discoverCertificateFiles(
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
                if (!isCertificateExtension($info->getFilename())) {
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

function opensslErrorSummary(): string
{
    $messages = [];
    while (($message = openssl_error_string()) !== false) {
        $messages[] = $message;
    }
    return $messages === [] ? 'not a readable X.509 certificate' : implode('; ', $messages);
}

function commonName(mixed $name): ?string
{
    if (!is_array($name) || !isset($name['CN'])) {
        return null;
    }
    return is_scalar($name['CN']) ? (string) $name['CN'] : null;
}

function utcTimestamp(int $timestamp): string
{
    return (new DateTimeImmutable('@' . $timestamp))
        ->setTimezone(new DateTimeZone('UTC'))
        ->format(DATE_ATOM);
}

/** @return array<string, mixed> */
function inspectCertificate(string $path, int $soonDays, float $now): array
{
    $contents = file_get_contents($path);
    if ($contents === false) {
        throw new RuntimeException('could not read certificate file');
    }

    $certificate = openssl_x509_read($contents);
    if ($certificate === false) {
        throw new RuntimeException(opensslErrorSummary());
    }
    $parsed = openssl_x509_parse($certificate);
    if ($parsed === false) {
        throw new RuntimeException(opensslErrorSummary());
    }

    $notBefore = $parsed['validFrom_time_t'] ?? null;
    $notAfter = $parsed['validTo_time_t'] ?? null;
    if (!is_int($notBefore) || !is_int($notAfter)) {
        throw new RuntimeException('certificate validity timestamps are unavailable');
    }

    $expiresInDays = round(($notAfter - $now) / 86400, 2);
    $expired = $now >= $notAfter;
    $expiringSoon = !$expired && $expiresInDays <= $soonDays;

    return [
        'path' => $path,
        'subject_common_name' => commonName($parsed['subject'] ?? null),
        'issuer_common_name' => commonName($parsed['issuer'] ?? null),
        'valid_from' => utcTimestamp($notBefore),
        'valid_to' => utcTimestamp($notAfter),
        'expires_in_days' => $expiresInDays,
        'expired' => $expired,
        'expiring_soon' => $expiringSoon,
    ];
}

try {
    $options = parseArguments(array_slice($argv, 1));
    if (!function_exists('openssl_x509_read') || !function_exists('openssl_x509_parse')) {
        throw new RuntimeException('The OpenSSL extension is required to inspect X.509 certificates.');
    }

    $deadline = microtime(true) + $options['timeout'];
    $discovered = discoverCertificateFiles(
        $options['files'],
        $options['directory'],
        $options['recursive'],
        $deadline
    );
    $errors = $discovered['errors'];
    $certificates = [];
    $now = microtime(true);

    foreach ($discovered['files'] as $path) {
        try {
            checkDeadline($deadline);
            $certificates[] = inspectCertificate($path, $options['days'], $now);
        } catch (Throwable $error) {
            $errors[] = ['path' => $path, 'error' => $error->getMessage()];
        }
    }

    usort($certificates, static fn (array $left, array $right): int => strcmp($left['path'], $right['path']));
    usort(
        $errors,
        static fn (array $left, array $right): int =>
            [$left['path'], $left['error']] <=> [$right['path'], $right['error']]
    );
    $expiredCount = count(array_filter($certificates, static fn (array $item): bool => $item['expired']));
    $expiringSoonCount = count(array_filter($certificates, static fn (array $item): bool => $item['expiring_soon']));
    $timedOut = $discovered['timed_out'] || microtime(true) > $deadline;

    $payload = [
        'checked_at' => gmdate('c'),
        'soon_days' => $options['days'],
        'timeout_seconds' => $options['timeout'],
        'recursive' => $options['recursive'],
        'file_count' => count($discovered['files']),
        'certificate_count' => count($certificates),
        'expired_count' => $expiredCount,
        'expiring_soon_count' => $expiringSoonCount,
        'timed_out' => $timedOut,
        'errors' => $errors,
        'certificates' => $certificates,
        'values_note' => 'Only public certificate metadata is reported; certificate contents and private keys are not emitted.',
    ];
    echo json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . PHP_EOL;
    exit($timedOut || $errors !== [] || $expiredCount > 0 || $expiringSoonCount > 0 ? 1 : 0);
} catch (Throwable $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(2);
}
