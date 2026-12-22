<?php

namespace KhalsaJio\SuspiciousLogin\Control;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;
use Psr\Log\LoggerInterface;
use SilverStripe\Control\Controller;
use SilverStripe\Control\Director;
use SilverStripe\Control\Email\Email;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Core\Validation\ValidationException;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\ORM\FieldType\DBHTMLText;
use SilverStripe\Security\Member;
use SilverStripe\Security\RememberLoginHash;
use SilverStripe\Security\Security;
use SilverStripe\Security\SecurityToken;
use SilverStripe\View\Requirements;
use SilverStripe\SessionManager\Models\LoginSession;
use Symfony\Component\Mailer\Exception\TransportExceptionInterface;

/**
 * Handles the "this wasn't me" link from the suspicious login email.
 *
 * GET shows a confirmation page, so email link scanners that open links can't trigger it.
 * POST locks the account, signs it out elsewhere and sends a password reset link.
 */
class ReportLoginController extends Controller
{
    private static array $url_handlers = [
        'report/$ID!/$Token!' => 'report',
    ];

    private static array $allowed_actions = [
        'report',
    ];

    /**
     * Stylesheet for the confirmation page. Point it at your own file, or set it to an empty string to
     * style the page from your theme.
     */
    private static string $stylesheet = 'khalsa-jio/silverstripe-suspicious-login: client/css/report.css';

    public function report(HTTPRequest $request): DBHTMLText
    {
        $attempt = $this->findAttempt((int) $request->param('ID'), (string) $request->param('Token'));

        if (!$attempt) {
            return $this->renderPage('invalid');
        }

        if (!$request->isPOST()) {
            return $this->renderPage('confirm', $attempt);
        }

        if (!SecurityToken::inst()->checkRequest($request)) {
            $this->httpError(400);
        }

        $this->handleReport($attempt);

        return $this->renderPage('done');
    }

    protected function findAttempt(int $id, string $token): ?SuspiciousLoginAttempt
    {
        /** @var ?SuspiciousLoginAttempt $attempt */
        $attempt = SuspiciousLoginAttempt::get()->byID($id);

        if (!$attempt || !$attempt->ReportTokenHash || !$attempt->Member()->exists()) {
            return null;
        }

        if (!hash_equals($attempt->ReportTokenHash, hash('sha256', $token))) {
            return null;
        }

        $lifetime = SuspiciousLogin::config()->get('report_link_lifetime_days') * 86400;

        if ($attempt->getCreatedTimestamp() + $lifetime < DBDatetime::now()->getTimestamp()) {
            return null;
        }

        return $attempt;
    }

    protected function handleReport(SuspiciousLoginAttempt $attempt): void
    {
        $settings = SuspiciousLogin::config()->get('on_report');
        $member = $attempt->Member();

        // Secure the account before using up the link, so the member can retry if something fails.
        // Unrelated invalid data on the member must not prevent the lock.
        if ($minutes = (int) ($settings['lock_account_minutes'] ?? 0)) {
            $member->LockedOutUntil = date('Y-m-d H:i:s', DBDatetime::now()->getTimestamp() + $minutes * 60);
            $member->write(skipValidation: true);
        }

        if (!empty($settings['revoke_remember_me_tokens'])) {
            RememberLoginHash::get()->filter('MemberID', $member->ID)->removeAll();
        }

        if (!empty($settings['revoke_sessions']) && class_exists(LoginSession::class)) {
            LoginSession::get()->filter('MemberID', $member->ID)->removeAll();
        }

        $attempt->Reported = true;
        $attempt->ReportTokenHash = null;
        $attempt->write();

        if (!empty($settings['send_password_reset']) && $member->Email) {
            $this->sendPasswordReset($member);
        }

        SuspiciousLogin::singleton()->extend('onSuspiciousLoginReported', $attempt);
    }

    protected function sendPasswordReset(Member $member): void
    {
        try {
            $token = $member->generateAutologinTokenAndStoreHash();

            Email::create()
                ->setHTMLTemplate('SilverStripe\\Control\\Email\\ForgotPasswordEmail')
                ->setData($member)
                ->setSubject(_t('SilverStripe\\Security\\Member.SUBJECTPASSWORDRESET', 'Your password reset link'))
                ->addData('PasswordResetLink', Security::getPasswordResetLink($member, $token))
                ->setTo($member->Email)
                ->send();
        } catch (TransportExceptionInterface | ValidationException $e) {
            Injector::inst()->get(LoggerInterface::class)->error(
                'Could not send password reset after a reported login: ' . $e->getMessage()
            );
        }
    }

    protected function renderPage(string $state, ?SuspiciousLoginAttempt $attempt = null): DBHTMLText
    {
        $stylesheet = (string) $this->config()->get('stylesheet');
        if ($stylesheet !== '') {
            Requirements::css($stylesheet);
        }

        return $this->customise([
            'Title' => _t(__CLASS__ . '.TITLE', 'Report a suspicious login'),
            'State' => $state,
            'Attempt' => $attempt,
            'FormAction' => Director::absoluteURL($this->getRequest()->getURL()),
            'SecurityID' => SecurityToken::inst()->getValue(),
            'SecurityTokenName' => SecurityToken::inst()->getName(),
        ])->renderWith(ReportLoginController::class);
    }
}
