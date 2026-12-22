<?php

namespace KhalsaJio\SuspiciousLogin\Extensions;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;
use Psr\Log\LoggerInterface;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse_Exception;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Core\Extension;
use SilverStripe\Core\Validation\ValidationResult;
use SilverStripe\Forms\FieldList;
use SilverStripe\Forms\GridField\GridField;
use SilverStripe\Forms\GridField\GridFieldConfig_RecordViewer;
use SilverStripe\Forms\TextField;
use SilverStripe\i18n\i18n;
use SilverStripe\ORM\HasManyList;
use SilverStripe\Security\Member;
use SilverStripe\Security\Permission;
use SilverStripe\Security\Security;
use Throwable;
use WeakMap;

/**
 * Records logins through Silverstripe's own hooks and adds login settings and history to the member in the CMS.
 *
 * @property ?string $AllowedLoginCountries
 * @method HasManyList<SuspiciousLoginAttempt> SuspiciousLoginAttempts()
 * @extends Extension<Member>
 */
class MemberExtension extends Extension
{
    private static array $db = [
        'AllowedLoginCountries' => 'Varchar(255)',
    ];

    private static array $has_many = [
        'SuspiciousLoginAttempts' => SuspiciousLoginAttempt::class,
    ];

    private static array $cascade_deletes = [
        'SuspiciousLoginAttempts',
    ];

    /**
     * Failures already recorded per request. silverstripe/mfa authenticates a failed
     * login twice in one request, which would otherwise record it twice.
     * Not private, so Silverstripe doesn't treat it as configuration.
     *
     * @var ?WeakMap<HTTPRequest, array<string, true>>
     */
    protected static ?WeakMap $recordedFailures = null;

    /**
     * Called by IdentityStore::logIn() for every interactive login, including the CMS
     * login form, MFA and SSO modules. Logins restored from a "remember me" cookie
     * don't call it, so they aren't recorded.
     */
    protected function onAfterMemberLoggedIn(): void
    {
        $service = SuspiciousLogin::singleton();
        $request = SuspiciousLogin::currentRequest();

        if (!$service->isEnabled() || !$service->shouldRecord($this->owner, $request)) {
            return;
        }

        try {
            $service->recordSuccessfulLogin($this->owner, $request);
        } catch (HTTPResponse_Exception $e) {
            throw $e;
        } catch (Throwable $e) {
            $this->logError($e);
        }
    }

    /**
     * Called for a wrong password on an existing member. Silverstripe only calls the failure
     * hooks when Member.lock_out_after_incorrect_logins or Security.login_recording is enabled.
     */
    /** @param array<string, mixed> $data */
    protected function onAuthenticationFailed(array $data, HTTPRequest $request): void
    {
        $this->recordFailure($this->owner, $data, $request);
    }

    /** @param array<string, mixed> $data */
    protected function onAuthenticationFailedUnknownUser(array $data, HTTPRequest $request): void
    {
        $this->recordFailure(null, $data, $request);
    }

    /**
     * Whether $editor (the current user by default) may change this member's allowed countries. Needs the
     * manage permission, and only administrators can change their own, so a member can't lift their own
     * restriction.
     */
    public function canEditAllowedLoginCountries(?Member $editor = null): bool
    {
        $editor ??= Security::getCurrentUser();
        if (!$editor) {
            return false;
        }

        if (Permission::checkMember($editor, 'ADMIN')) {
            return true;
        }

        return Permission::checkMember($editor, SuspiciousLoginAttempt::PERMISSION_MANAGE_COUNTRIES)
            && (int) $editor->ID !== (int) $this->owner->ID;
    }

    /**
     * Rejects anything that isn't a country code, such as "New Zealand" or "UK". Dropping it silently
     * would leave the member with no restriction, or one that never matches.
     */
    protected function updateValidate(ValidationResult $result): void
    {
        if (!$this->owner->isChanged('AllowedLoginCountries')) {
            return;
        }

        $countries = array_change_key_case(i18n::getData()->getCountries(), CASE_UPPER);
        $codes = preg_split('/[\s,;]+/', (string) $this->owner->AllowedLoginCountries, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        $invalid = array_filter($codes, fn (string $code): bool => !isset($countries[strtoupper($code)]));

        if ($invalid) {
            $result->addFieldError('AllowedLoginCountries', _t(
                __CLASS__ . '.INVALID_COUNTRIES',
                'Not a two-letter country code: {codes}. Use codes such as "NZ, AU, GB".',
                ['codes' => implode(', ', $invalid)]
            ));
        }
    }

    protected function onBeforeWrite(): void
    {
        // Enforce the permission on save too, not only in the form. Code running without a logged-in
        // user, such as tasks and imports, can still set the field.
        if (
            $this->owner->isChanged('AllowedLoginCountries')
            && Security::getCurrentUser()
            && !$this->canEditAllowedLoginCountries()
        ) {
            $this->owner->AllowedLoginCountries = $this->owner->getChangedFields()['AllowedLoginCountries']['before'];
        }

        if ($this->owner->isChanged('AllowedLoginCountries')) {
            preg_match_all('/\b[A-Za-z]{2}\b/', (string) $this->owner->AllowedLoginCountries, $matches);
            $codes = array_unique(array_map(strtoupper(...), $matches[0]));
            $this->owner->AllowedLoginCountries = $codes ? implode(', ', $codes) : null;
        }
    }

    protected function updateCMSFields(FieldList $fields): void
    {
        $fields->removeByName(['AllowedLoginCountries', 'SuspiciousLoginAttempts']);

        $canView = Permission::check(SuspiciousLoginAttempt::PERMISSION_VIEW);
        $canEdit = $this->canEditAllowedLoginCountries();

        if (!$this->owner->exists() || (!$canView && !$canEdit)) {
            return;
        }

        $tab = 'Root.' . _t(__CLASS__ . '.TAB', 'Login security');

        $countries = TextField::create(
            'AllowedLoginCountries',
            _t(__CLASS__ . '.ALLOWED_COUNTRIES', 'Allowed login countries')
        )->setDescription(_t(
            __CLASS__ . '.ALLOWED_COUNTRIES_DESCRIPTION',
            'Two-letter country codes separated by commas, for example "NZ, AU". '
            . 'Logins from other countries are flagged as suspicious. Leave empty to use the site default.'
        ));

        if (!$canEdit) {
            $countries = $countries->performReadonlyTransformation()->setDescription(_t(
                __CLASS__ . '.ALLOWED_COUNTRIES_READONLY',
                "Only people with the \"Change other members' allowed login countries\" permission can change this, "
                . 'and only administrators can change their own.'
            ));
        }

        $fields->addFieldToTab($tab, $countries);

        if ($canView) {
            $fields->addFieldToTab($tab, GridField::create(
                'SuspiciousLoginAttempts',
                _t(__CLASS__ . '.HISTORY', 'Login history'),
                $this->owner->SuspiciousLoginAttempts(),
                GridFieldConfig_RecordViewer::create(20)
            ));
        }
    }

    /** @param array<string, mixed> $data */
    private function recordFailure(?Member $member, array $data, HTTPRequest $request): void
    {
        $service = SuspiciousLogin::singleton();

        if (!$service->isEnabled()) {
            return;
        }

        $identifier = $data['Email'] ?? null;
        $identifier = is_string($identifier) ? $identifier : null;

        $recorded = MemberExtension::$recordedFailures ??= new WeakMap();
        $key = mb_strtolower((string) $identifier);
        if (isset($recorded[$request][$key])) {
            return;
        }
        $recorded[$request] = [$key => true] + ($recorded[$request] ?? []);

        try {
            $service->recordFailedLogin($member, $identifier, $request);
        } catch (Throwable $e) {
            $this->logError($e);
        }
    }

    private function logError(Throwable $e): void
    {
        Injector::inst()->get(LoggerInterface::class)->error(
            'Suspicious login recording failed: ' . $e->getMessage(),
            ['exception' => $e]
        );
    }
}
