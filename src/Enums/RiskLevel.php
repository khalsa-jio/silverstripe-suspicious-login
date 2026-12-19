<?php

namespace KhalsaJio\SuspiciousLogin\Enums;

enum RiskLevel: string
{
    case Low = 'low';
    case Medium = 'medium';
    case High = 'high';
}
