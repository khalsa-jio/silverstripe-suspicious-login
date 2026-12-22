# Development

## Setup

```bash
git clone https://github.com/khalsa-jio/silverstripe-suspicious-login.git
cd silverstripe-suspicious-login
composer install
```

## Tests

The tests use SQLite in memory, so no database server is needed:

```bash
SS_DATABASE_CLASS=SQLite3Database SS_SQLITE_DATABASE_PATH=:memory: SS_DATABASE_NAME=test vendor/bin/phpunit
```

Add `SS_PHPUNIT_FLUSH=1` after adding classes or changing the database schema.

HTTP calls to geolocation and reputation services are faked with Guzzle's `MockHandler`. Fakes for drivers, presets and extensions are in `tests/php/Fake/`.

## Linting

```bash
composer lint       # everything below, read-only
composer lint-fix   # apply Rector and phpcbf fixes
```

| Tool | Config | Command |
|---|---|---|
| parallel-lint | | `vendor/bin/parallel-lint src tests` |
| PHP_CodeSniffer (PSR-12) | `phpcs.xml.dist` | `composer phpcs` |
| Rector (PHP 8.3, dead code, type declarations) | `rector.php` | `composer rector` |
| PHPStan level 7 with [silverstan](https://github.com/Cambis/silverstan) | `phpstan.neon.dist` | `composer phpstan` |

silverstan expects class names instead of `self::` in Silverstripe classes, so Rector's `ClassConstantToSelfClassRector` is skipped.

## CI

GitHub Actions runs [silverstripe/gha-ci](https://github.com/silverstripe/gha-ci) (PHPUnit, phpcs and PHPStan) and a lint job for parallel-lint and Rector on every push and pull request.
