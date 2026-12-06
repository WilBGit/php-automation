<?php

declare(strict_types=1);

function usage(): void
{
    fwrite(STDOUT, "Usage: php report-php-runtime-configuration.php [--extension=name]...\n");
}

/** @return array{extensions: array<int, string>} */
function parseArguments(array $arguments): array
{
    $extensions = [];
    foreach ($arguments as $argument) {
        if (str_starts_with($argument, '--extension=')) {
            $name = trim(substr($argument, 12));
            if ($name === '' || preg_match('/^[A-Za-z0-9_.-]+$/', $name) !== 1) {
                throw new InvalidArgumentException('--extension= must contain a valid extension name.');
            }
            $extensions[] = $name;
        } elseif ($argument === '--help' || $argument === '-h') {
            usage();
            exit(0);
        } else {
            throw new InvalidArgumentException("Unknown argument: {$argument}");
        }
    }

    $extensions = array_values(array_unique($extensions));
    usort($extensions, static function (string $left, string $right): int {
        $comparison = strcasecmp($left, $right);
        return $comparison !== 0 ? $comparison : strcmp($left, $right);
    });

    return ['extensions' => $extensions];
}

function readIniValue(string $name): ?string
{
    $value = ini_get($name);
    return $value === false ? null : (string) $value;
}

try {
    $options = parseArguments(array_slice($argv, 1));
    $loadedExtensions = get_loaded_extensions();
    usort($loadedExtensions, static function (string $left, string $right): int {
        $comparison = strcasecmp($left, $right);
        return $comparison !== 0 ? $comparison : strcmp($left, $right);
    });

    $extensionChecks = [];
    foreach ($options['extensions'] as $extension) {
        $extensionChecks[] = [
            'name' => $extension,
            'loaded' => extension_loaded($extension),
        ];
    }

    $iniNames = [
        'memory_limit',
        'max_execution_time',
        'max_input_vars',
        'upload_max_filesize',
        'post_max_size',
        'default_charset',
        'date.timezone',
        'display_errors',
        'log_errors',
    ];
    $iniSettings = [];
    foreach ($iniNames as $name) {
        $iniSettings[$name] = readIniValue($name);
    }

    $scannedIniFiles = php_ini_scanned_files();
    $scannedIniFileCount = 0;
    if ($scannedIniFiles !== false && trim($scannedIniFiles) !== '') {
        $scannedIniFileList = preg_split('/\R+/', trim($scannedIniFiles), -1, PREG_SPLIT_NO_EMPTY);
        $scannedIniFileCount = is_array($scannedIniFileList) ? count($scannedIniFileList) : 0;
    }

    $payload = [
        'php_version' => PHP_VERSION,
        'zend_version' => zend_version(),
        'sapi' => PHP_SAPI,
        'os_family' => PHP_OS_FAMILY,
        'architecture_bits' => PHP_INT_SIZE * 8,
        'default_timezone' => date_default_timezone_get(),
        'loaded_extension_count' => count($loadedExtensions),
        'loaded_extensions' => $loadedExtensions,
        'extension_checks' => $extensionChecks,
        'ini_file_loaded' => php_ini_loaded_file() !== false,
        'scanned_ini_file_count' => $scannedIniFileCount,
        'ini_settings' => $iniSettings,
        'values_note' => 'Only an allowlist of non-secret runtime settings is reported; environment values and file paths are omitted.',
    ];

    echo json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . PHP_EOL;
} catch (Throwable $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(2);
}
