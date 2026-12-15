<?php

declare(strict_types=1);

/**
 * Read-only heuristic scan for calls to removed or deprecated PHP built-ins.
 * PHP's tokenizer ignores comments and string contents; user-defined functions
 * with the same names can still be reported. No source files are modified.
 *
 * Usage: php scripts/audit-php-deprecated-functions.php --file=legacy.php [--max-bytes=5000000] [--timeout=30]
 */
const DEPRECATED_FUNCTIONS = [
    'create_function', 'each', 'ereg', 'eregi', 'eregi_replace', 'ereg_replace',
    'split', 'spliti', 'mysql_connect', 'mysql_pconnect', 'mysql_query',
    'mysql_select_db', 'mysql_fetch_array', 'mysql_fetch_assoc', 'mysql_num_rows',
    'mysql_real_escape_string', 'mysql_error', 'mysql_close', 'money_format',
    'strftime', 'gmstrftime', 'utf8_encode', 'utf8_decode',
];

/** @return array<int, array{line:int, function:string}> */
function findDeprecatedCalls(string $source): array
{
    $tokens = token_get_all($source, TOKEN_PARSE);
    $findings = [];
    $count = count($tokens);
    for ($index = 0; $index < $count; $index++) {
        $token = $tokens[$index];
        if (!is_array($token) || $token[0] !== T_STRING) {
            continue;
        }
        $name = strtolower($token[1]);
        if (!in_array($name, DEPRECATED_FUNCTIONS, true)) {
            continue;
        }

        $previous = null;
        for ($back = $index - 1; $back >= 0; $back--) {
            if (is_array($tokens[$back]) && in_array($tokens[$back][0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                continue;
            }
            $previous = $tokens[$back];
            break;
        }
        $next = null;
        for ($forward = $index + 1; $forward < $count; $forward++) {
            if (is_array($tokens[$forward]) && in_array($tokens[$forward][0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                continue;
            }
            $next = $tokens[$forward];
            break;
        }
        if ($next !== '(') {
            continue;
        }
        if (is_array($previous) && in_array($previous[0], [T_FUNCTION, T_OBJECT_OPERATOR, T_DOUBLE_COLON], true)) {
            continue;
        }
        if (defined('T_NULLSAFE_OBJECT_OPERATOR') && is_array($previous) && $previous[0] === T_NULLSAFE_OBJECT_OPERATOR) {
            continue;
        }
        $findings[] = ['line' => $token[2], 'function' => $name];
    }
    return $findings;
}

function positiveOption(string $value, string $name, int $maximum): int
{
    if (preg_match('/^[1-9][0-9]*$/D', $value) !== 1 || (int) $value > $maximum) {
        throw new InvalidArgumentException("{$name} must be from 1 to {$maximum}.");
    }
    return (int) $value;
}

try {
    if (PHP_SAPI !== 'cli') {
        throw new InvalidArgumentException('CLI only.');
    }
    $file = null;
    $maxBytes = 5_000_000;
    $timeout = 30;
    foreach (array_slice($argv, 1) as $argument) {
        if (str_starts_with($argument, '--file=') && $file === null) {
            $file = substr($argument, 7);
        } elseif (str_starts_with($argument, '--max-bytes=')) {
            $maxBytes = positiveOption(substr($argument, 12), '--max-bytes', 20_000_000);
        } elseif (str_starts_with($argument, '--timeout=')) {
            $timeout = positiveOption(substr($argument, 10), '--timeout', 300);
        } elseif (in_array($argument, ['--help', '-h'], true) && count($argv) === 2) {
            echo "Usage: php audit-php-deprecated-functions.php --file=PATH [--max-bytes=5000000] [--timeout=30]", PHP_EOL;
            exit(0);
        } else {
            throw new InvalidArgumentException('Unknown or repeated argument. Use --help.');
        }
    }
    if ($file === null || $file === '') {
        throw new InvalidArgumentException('Supply --file=PATH.');
    }
    if (is_link($file) || !is_file($file)) {
        throw new InvalidArgumentException('Expected a regular non-symlink PHP source file.');
    }
    $size = filesize($file);
    if ($size === false || $size > $maxBytes) {
        throw new InvalidArgumentException('Input exceeds --max-bytes or cannot be sized.');
    }
    $started = microtime(true);
    $source = file_get_contents($file);
    if ($source === false || strlen($source) > $maxBytes) {
        throw new RuntimeException('Could not read bounded PHP source.');
    }
    $findings = findDeprecatedCalls($source);
    $timedOut = (microtime(true) - $started) > $timeout;
    $payload = [
        'file' => $file,
        'deprecated_call_count' => count($findings),
        'timed_out' => $timedOut,
        'ok' => !$timedOut && $findings === [],
        'findings' => $findings,
        'note' => 'Heuristic built-in name list; user-defined functions with matching names may be reported.',
    ];
    echo json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), PHP_EOL;
    exit($timedOut ? 2 : ($payload['ok'] ? 0 : 1));
} catch (Throwable $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(2);
}
