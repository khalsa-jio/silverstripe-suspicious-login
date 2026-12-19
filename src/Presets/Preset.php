<?php

namespace KhalsaJio\SuspiciousLogin\Presets;

use KhalsaJio\SuspiciousLogin\Actions\Action;
use KhalsaJio\SuspiciousLogin\Checks\Check;
use KhalsaJio\SuspiciousLogin\Enums\RiskLevel;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;

abstract class Preset
{
    protected ?int $mediumRiskThreshold = null;

    protected ?int $highRiskThreshold = null;

    /** @return array<int, Check> */
    abstract public function checks(): array;

    /**
     * The actions to run for a medium risk login.
     *
     * @return Action|array<int, Action>
     */
    public function onMediumRisk(): Action|array
    {
        return [];
    }

    /**
     * The actions to run for a high risk login.
     *
     * @return Action|array<int, Action>
     */
    public function onHighRisk(): Action|array
    {
        return [];
    }

    /**
     * Only the actions for the given level run; high risk does not also run medium risk actions.
     *
     * @return array<int, Action>
     */
    public function actions(RiskLevel $riskLevel): array
    {
        $actions = match ($riskLevel) {
            RiskLevel::Low => [],
            RiskLevel::Medium => $this->onMediumRisk(),
            RiskLevel::High => $this->onHighRisk(),
        };

        return is_array($actions) ? $actions : [$actions];
    }

    public function riskLevel(int $score): RiskLevel
    {
        $thresholds = SuspiciousLogin::config()->get('risk_thresholds');

        if ($score >= ($this->highRiskThreshold ?? $thresholds['high'])) {
            return RiskLevel::High;
        }

        if ($score >= ($this->mediumRiskThreshold ?? $thresholds['medium'])) {
            return RiskLevel::Medium;
        }

        return RiskLevel::Low;
    }
}
