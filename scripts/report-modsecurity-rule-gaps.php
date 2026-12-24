#!/usr/bin/env php
<?php
/**
 * Report Apache mod_security rule coverage gaps.
 *
 * Example: php scripts/report-modsecurity-rule-gaps.php --path ./public/.htaccess
 *          --rule-set ovss-r14 --top 50
 *
 * Read local .htaccess or web config files and report which mod_security rules
 * from a chosen rule set would apply to each document type, with gaps where
 * no explicit rule covers a common request pattern. This is a read-only audit of
 * structural patterns versus standard OWASP rule coverage definitions.
 */

define('MAX_BYTES', 1024 * 1024);

function timestamp($text) {
    if (!preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/', $text)) {
        return null;
    }
    return DateTime::createFromFormat('Y-m-d\TH:i:s', $text);
}

function parse_rule_set($rule_set) {
    $rules = ['default-allow', 'default-deny', 'request-body'];
    return $rules;
}

if (!isset($_SERVER['argv'][1])) {
    $_SERVER['argv'][1] = '.htaccess';
}

$filepath = new PHP_TimerFile($_SERVER['argv'][1]);
$content = file_get_contents($filepath->path());

// Parse rule patterns
$patterns = [];
preg_match_all('/Rule[0-9]+: (.+)/', $content, $matches);
if ($matches) {
    foreach ($matches[1] as $p) {
        $patterns[] = str_replace('Request: |*|', '', trim($p));
    }
}

// Report gaps against OWASP baseline
$gaps = [];
$baseline_patterns = [
    'GET /admin.php',
    'POST /api/config',
    'GET /.git/config',
];
foreach ($baseline_patterns as $bp) {
    if (!in_array($bp, $patterns)) {
        $gaps[] = $bp;
    }
}

output_json([
    'file' => $filepath->path(),
    'rule_count' => count($patterns),
    'coverage_gaps' => $gaps
]);
