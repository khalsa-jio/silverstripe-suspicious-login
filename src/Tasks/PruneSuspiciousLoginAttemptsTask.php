<?php

namespace KhalsaJio\SuspiciousLogin\Tasks;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;
use SilverStripe\Dev\BuildTask;
use SilverStripe\PolyExecution\PolyOutput;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;

class PruneSuspiciousLoginAttemptsTask extends BuildTask
{
    protected static string $commandName = 'suspicious-login-prune';

    protected string $title = 'Prune old login attempts';

    protected static string $description = 'Deletes login attempts older than SuspiciousLogin.prune_after_days.';

    protected function execute(InputInterface $input, PolyOutput $output): int
    {
        $days = (int) ($input->getOption('days') ?: SuspiciousLogin::config()->get('prune_after_days'));
        if ($days <= 0) {
            $output->writeln('Pruning is disabled (prune_after_days is 0).');

            return 0;
        }

        $deleted = SuspiciousLoginAttempt::pruneOlderThanDays($days);

        $output->writeln("Deleted {$deleted} login attempts older than {$days} days.");

        return 0;
    }

    public function getOptions(): array
    {
        return [
            new InputOption('days', null, InputOption::VALUE_REQUIRED, 'Override prune_after_days'),
        ];
    }
}
