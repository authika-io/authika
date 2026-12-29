# Authika website

The public site, built with [Astro](https://astro.build). It is **not published**:
the project owner decided on 2026-12-29 to wait for legal advice on the name
([brand review](../docs/brand-review.md)).

```sh
npm ci --ignore-scripts
npm run dev
```

`npm run build` writes static files to `dist`. The pages load nothing from
other sites. Set `ASTRO_TELEMETRY_DISABLED=1` to stop the build tool from
sending usage data.

`src/data/features.js` holds every feature claim with its status and the page
that supports it. Change the status there when the code changes.
