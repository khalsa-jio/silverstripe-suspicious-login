<?php

namespace KhalsaJio\SuspiciousLogin\Actions;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;
use SilverStripe\Control\Email\Email;
use SilverStripe\Security\Group;

/**
 * Emails a security contact about the login. Defaults to the `admin_notification_emails`
 * config, or the members of a group passed to toGroup().
 */
class NotifyAdminsAction extends Action
{
    /** @var array<int, string> */
    protected array $emails = [];

    protected ?string $groupCode = null;

    /** @param array<int, string> $emails */
    public function to(array $emails): static
    {
        $this->emails = $emails;

        return $this;
    }

    public function toGroup(string $groupCode): static
    {
        $this->groupCode = $groupCode;

        return $this;
    }

    public function execute(SuspiciousLoginAttempt $attempt): void
    {
        $recipients = $this->recipients();

        if (!$recipients) {
            return;
        }

        $member = $attempt->Member();
        $who = $member->exists() && $member->Email
            ? $member->Email
            : _t(__CLASS__ . '.UNKNOWN_ACCOUNT', 'an unknown account');

        $email = Email::create()
            ->setTo($recipients)
            ->setSubject(_t(
                __CLASS__ . '.SUBJECT',
                'Suspicious login by {member}',
                ['member' => $who]
            ))
            ->setHTMLTemplate('KhalsaJio\\SuspiciousLogin\\Email\\AdminNotificationEmail')
            ->setData(SuspiciousLogin::singleton()->emailData($attempt));

        SuspiciousLogin::singleton()->extend('updateAdminNotificationEmail', $email, $attempt);

        $email->send();
    }

    /** @return array<int, string> */
    protected function recipients(): array
    {
        $emails = $this->emails ?: (array) SuspiciousLogin::config()->get('admin_notification_emails');

        if ($this->groupCode && ($group = Group::get()->filter('Code', $this->groupCode)->first())) {
            $emails = array_merge($emails, $group->Members()->filter('Email:not', null)->column('Email'));
        }

        return array_values(array_unique(array_filter($emails)));
    }
}
