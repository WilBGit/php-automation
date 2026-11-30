<?php

declare(strict_types=1);

$urls = [];
$timeout = 10;
$jsonOutput = false;

foreach (array_slice($argv, 1) as $argument) {
    if (str_starts_with($argument, '--url=')) {
        $urls[] = substr($argument, 6);
    } elseif (str_starts_with($argument, '--timeout=')) {
        $timeout = max(1, min(120, (int) substr($argument, 10)));
    } elseif ($argument === '--json') {
        $jsonOutput = true;
    } elseif ($argument === '--help' || $argument === '-h') {
        fwrite(STDOUT, "Usage: php check-urls.php --url=https://example.com [--url=https://php.net] [--timeout=10] [--json]\n");
        exit(0);
    }
}

if ($urls === []) {
    fwrite(STDERR, "At least one --url= value is required. Use --help for usage.\n");
    exit(2);
}

function checkUrl(string $url, int $timeout): array
{
    $started = microtime(true);
    $result = [
        'url' => $url,
        'status' => null,
        'ok' => false,
        'latency_ms' => null,
        'error' => null,
    ];

    if (filter_var($url, FILTER_VALIDATE_URL) === false) {
        $result['error'] = 'invalid URL';
        return $result;
    }

    if (function_exists('curl_init')) {
        $curl = curl_init($url);
        curl_setopt_array($curl, [
            CURLOPT_NOBODY => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => $timeout,
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_USERAGENT => 'php-automation-url-check/1.0',
        ]);
        curl_exec($curl);
        $error = curl_error($curl);
        $status = curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        curl_close($curl);
        $result['status'] = $status > 0 ? $status : null;
        $result['error'] = $error !== '' ? $error : null;
    } else {
        $context = stream_context_create([
            'http' => [
                'method' => 'HEAD',
                'timeout' => $timeout,
                'ignore_errors' => true,
                'user_agent' => 'php-automation-url-check/1.0',
            ],
        ]);
        $headers = @get_headers($url, true, $context);
        if ($headers === false) {
            $result['error'] = 'request failed and cURL is unavailable';
        } else {
            $statusLine = is_array($headers[0] ?? null) ? end($headers[0]) : ($headers[0] ?? '');
            if (preg_match('/\s(\d{3})\s/', (string) $statusLine, $matches) === 1) {
                $result['status'] = (int) $matches[1];
            }
        }
    }

    $result['latency_ms'] = round((microtime(true) - $started) * 1000, 2);
    $result['ok'] = $result['status'] !== null && $result['status'] >= 200 && $result['status'] < 400 && $result['error'] === null;
    return $result;
}

$results = array_map(static fn (string $url): array => checkUrl($url, $timeout), $urls);
$payload = [
    'checked_at' => gmdate('c'),
    'timeout_seconds' => $timeout,
    'ok' => count(array_filter($results, static fn (array $result): bool => $result['ok'])) === count($results),
    'results' => $results,
];

if ($jsonOutput || true) {
    echo json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL;
}
exit($payload['ok'] ? 0 : 1);
