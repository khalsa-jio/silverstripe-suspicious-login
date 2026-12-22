<?php

namespace KhalsaJio\SuspiciousLogin\Actions;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;
use Psr\Log\LoggerInterface;
use SilverStripe\Control\Cookie;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Control\HTTPResponse_Exception;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Core\Validation\ValidationResult;
use SilverStripe\Security\IdentityStore;
use SilverStripe\Security\Security;
use Throwable;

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
        // Log out first, so nothing that fails below can leave the member logged in
        $request = SuspiciousLogin::currentRequest();
        Injector::inst()->get(IdentityStore::class)->logOut($request);
        $this->startFreshSession($request);

        $attempt->Blocked = true;
        $attempt->write();

        try {
            SuspiciousLogin::singleton()->extend('onSuspiciousLoginBlocked', $attempt);
        } catch (HTTPResponse_Exception $e) {
            throw $e;
        } catch (Throwable $e) {
            Injector::inst()->get(LoggerInterface::class)->error(
                'onSuspiciousLoginBlocked failed: ' . $e->getMessage(),
                ['exception' => $e]
            );
        }

        $this->respond($attempt);
    }

    /**
     * Logging out destroys the session and expires its cookie, which would drop the
     * message shown on the login form. Start a new, empty session for the message and
     * queue its cookie after the expiry so the browser keeps it.
     */
    protected function startFreshSession(HTTPRequest $request): void
    {
        $session = $request->getSession();
        $session->start($request);

        if (!session_id()) {
            return;
        }

        $params = session_get_cookie_params();
        Cookie::set(
            (string) session_name(),
            session_id(),
            0,
            $params['path'],
            $params['domain'] ?: null,
            (bool) $params['secure'],
            true,
            $params['samesite']
        );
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
