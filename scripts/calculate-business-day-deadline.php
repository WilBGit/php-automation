<?php

declare(strict_types=1);

/**
 * PHP 8 CLI. Count working days after a date, excluding weekends and any
 * explicitly supplied holidays. No files, remote calendars or local time zones.
 *
 * php scripts/calculate-business-day-deadline.php --start=2026-01-02 --days=3 --holiday=2026-01-05
 * Repeat --holiday for additional closures. Dates are YYYY-MM-DD. Exit 2 on bad input.
 */
function parseDate(string $text): DateTimeImmutable
{
    if (preg_match('/^([0-9]{4})-([0-9]{2})-([0-9]{2})$/D', $text, $parts) !== 1
        || !checkdate((int) $parts[2], (int) $parts[3], (int) $parts[1])) {
        throw new InvalidArgumentException('Expected a valid YYYY-MM-DD date.');
    }
    return new DateTimeImmutable($text, new DateTimeZone('UTC'));
}

function deadline(DateTimeImmutable $start, int $days, array $holidays): array
{
    $date = $start;
    $oneDay = new DateInterval('P1D');
    $working = $weekends = $closures = 0;
    while ($working < $days) {
        $date = $date->add($oneDay);
        if ((int) $date->format('Y') > 9999) {
            throw new InvalidArgumentException('Deadline exceeds the supported year range.');
        }
        // A holiday on a weekend must not count as a second skipped day.
        if ((int) $date->format('N') >= 6) {
            ++$weekends;
        } elseif (isset($holidays[$date->format('Y-m-d')])) {
            ++$closures;
        } else {
            ++$working;
        }
    }
    return [
        'start_exclusive' => $start->format('Y-m-d'),
        'business_days' => $working,
        'weekend_days_skipped' => $weekends,
        'weekday_holidays_skipped' => $closures,
        'calendar_days_elapsed' => $working + $weekends + $closures,
        'due_date' => $date->format('Y-m-d'),
    ];
}

if (PHP_SAPI !== 'cli') {
    exit(2);
}
if ($argc === 2 && in_array($argv[1], ['-h', '--help'], true)) {
    echo "Usage: php calculate-business-day-deadline.php --start=YYYY-MM-DD --days=1..10000 [--holiday=YYYY-MM-DD ...]\n";
    echo "The start date is excluded. Only Monday through Friday count.\n";
    exit(0);
}

try {
    $start = $days = null;
    $holidays = [];
    foreach (array_slice($argv, 1) as $arg) {
        if (str_starts_with($arg, '--start=') && $start === null) {
            $start = parseDate(substr($arg, 8));
        } elseif (str_starts_with($arg, '--days=') && $days === null) {
            $value = substr($arg, 7);
            if (!preg_match('/^(?:[1-9][0-9]{0,3}|10000)$/D', $value)) {
                throw new InvalidArgumentException('--days must be an integer from 1 to 10000.');
            }
            $days = (int) $value;
        } elseif (str_starts_with($arg, '--holiday=')) {
            $holiday = parseDate(substr($arg, 10));
            $holidays[$holiday->format('Y-m-d')] = true;
            if (count($holidays) > 1000) {
                throw new InvalidArgumentException('At most 1000 distinct holidays are supported.');
            }
        } else {
            throw new InvalidArgumentException('Unknown or repeated option. See --help.');
        }
    }
    if ($start === null || $days === null) {
        throw new InvalidArgumentException('Both --start and --days are required.');
    }
    echo json_encode(deadline($start, $days, $holidays), JSON_THROW_ON_ERROR), PHP_EOL;
} catch (InvalidArgumentException $e) {
    fwrite(STDERR, json_encode(['error' => $e->getMessage()]) . PHP_EOL);
    exit(2);
}
