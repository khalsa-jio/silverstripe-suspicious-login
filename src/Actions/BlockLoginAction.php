<?php

namespace KhalsaJio\SuspiciousLogin\Actions;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Control\HTTPResponse_Exception;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Core\Validation\ValidationResult;
use SilverStripe\Security\IdentityStore;
use SilverStripe\Security\Security;

/**
 * Logs the member out again and sends them back to the login form with a message.
 * This ends the request, so list it after the other actions.
 */
class BlockLoginAction extends Action
{
    protected ?string $message = null;

    public function message(string $message): static
    {
        $this->message = $message;

        return $this;
    }

    public function execute(SuspiciousLoginAttempt $attempt): void
    {
        $attempt->Blocked = true;
        $attempt->write();

        SuspiciousLogin::singleton()->extend('onSuspiciousLoginBlocked', $attempt);

        $request = SuspiciousLogin::currentRequest();
        Injector::inst()->get(IdentityStore::class)->logOut($request);

        $this->respond($attempt);
    }

    protected function respond(SuspiciousLoginAttempt $attempt): never
    {
        $message = $this->message ?? _t(
            __CLASS__ . '.MESSAGE',
            'We blocked this login because it looked suspicious. Please contact support if this was you.'
        );

        Security::singleton()->setSessionMessage($message, ValidationResult::TYPE_ERROR);

        $response = HTTPResponse::create()->redirect(Security::login_url());

        throw new HTTPResponse_Exception($response);
    }
}
