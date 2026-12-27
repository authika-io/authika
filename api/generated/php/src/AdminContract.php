<?php
declare(strict_types=1);

namespace Authika;

/** Generated from api/admin-demo/0.1.0.json in authika-io/authika. Do not edit. */
final class AdminContract
{
    public const SPEC_VERSION = '0.1.0';
    public const SPEC_DIGEST = '0a4a89c35f12b88af2514f4f7186413c5d04e6673c136cab4ea3645a1bf8a898';
    public const ENDPOINT = 'http://127.0.0.1:8082/api';
    public const SLUG = '/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/D';
    public const REVISION = '/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/D';
    public const MAX_PAGE = 100;
    public const RETRYABLE = ['read', 'list'];
    public const ERRORS = [
        400 => 'invalid',
        401 => 'unauthorized',
        403 => 'denied',
        404 => 'not_found',
        409 => 'conflict',
        503 => 'unavailable',
    ];
}
