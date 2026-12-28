package io.authika;

import java.util.Map;
import java.util.Set;

/** Generated from api/admin-demo/0.1.0.json in authika-io/authika. Do not edit. */
public final class AdminContract {
    /** Version of the administration API specification. */
    public static final String SPEC_VERSION = "0.1.0";
    /** SHA-256 of that specification. */
    public static final String SPEC_DIGEST = "0a4a89c35f12b88af2514f4f7186413c5d04e6673c136cab4ea3645a1bf8a898";
    static final String ENDPOINT = "http://127.0.0.1:8082/api";
    static final String SLUG = "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$";
    static final String REVISION = "^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$";
    static final int MAX_PAGE = 100;
    static final Set<String> RETRYABLE = Set.of("read", "list");
    static final Map<Integer, String> ERRORS = Map.of(
        400, "invalid",
        401, "unauthorized",
        403, "denied",
        404, "not_found",
        409, "conflict",
        503, "unavailable");

    private AdminContract() {}
}
