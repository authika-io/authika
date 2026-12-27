# Branding, custom domains and translations

These process-local models cover #217, #218, #219 and #220 for the
[hosted login preview](m2-hosted-login.md). No route serves them.

## Themes

A theme has exactly five settings: `text`, `background`, `accent`, `on_accent`
and `font`. Colors use `#rrggbb`. Fonts are `system` or `serif`. Unknown or
repeated settings are rejected, so a theme cannot carry markup, CSS or an
authentication setting. Text and button colors need a contrast of at least
4.5 to 1. The built-in default applies when nothing is published.

Client settings override realm settings, and neither affects another client.
Each publication requires the current revision. `rollback` republishes one of
the last 32 versions. A failed publication keeps the active version.

`Login::render_branded` adds only the generated style and an optional logo.
Prompts and the multi-factor notice come from the same renderer as the plain
page. Serve the page with a Content Security Policy that permits this style by
hash or nonce and allows images from the same origin only.

Logos must be PNG files up to 256 KiB and 1024 pixels per side. The check
covers the signature, dimensions, chunk bounds and trailing data. It does not
decode the image or verify chunk checksums. SVG is not accepted. Resolve the
realm before serving a logo and send `image/png` with `nosniff`.

## Custom domains

1. `claim` returns a TXT record for `_authika.<host>`. The value differs per
   realm. A claim lapses after seven days and reserves nothing.
2. `verify` compares the published record. Repeat it well before 30 days pass.
   A resolver failure changes nothing and does not extend the last check. An
   answer without the record stops routing.
3. `install` accepts a certificate that names the exact host, is valid now and
   does not expire before the one it replaces. The TLS adapter must verify
   the chain and the private key first.
4. `route` returns the realm while ownership and certificate are both current.
   `renewal_due` turns true 30 days before the certificate expires.

One realm can hold a domain at a time. A new owner never inherits the previous
certificate. Hosts below the platform domain cannot be claimed.

The issuer is fixed per realm and never follows a custom domain. Discovery,
tokens and client redirect allowlists stay unchanged. `check_continuation`
accepts internal login redirects below `/login/` on the issuer host or the
realm's live domain, and requires the realm's own issuer.

## Translations

The application supplies a fixed base catalog. A translation can only use its
keys and must keep the same placeholders for each message. `publish` returns
the untranslated keys. Rendering falls back from `fr-ca` to `fr` and then to
the base. Locales use lowercase `xx` or `xx-yy`.

Rendering escapes the message and every value once and never expands a value
again. It requires the exact arguments. Control characters and bidirectional
overrides are rejected. Use the result as HTML text or in a quoted attribute,
never in a script, a style or a URL.

## Verification

```sh
cargo test --locked -p iam-core --lib -- branding:: domains:: localization::
cargo test --locked -p iam-core --test hosted_login
```

The tests cover hostile values, foreign realms, stale and concurrent changes,
rollback, expiry boundaries, DNS outage and lost ownership with synthetic
names. No DNS lookup or certificate authority is contacted. Durable storage,
the DNS and TLS adapters, an accessibility review of the final page and human
security review are required before runtime use.
