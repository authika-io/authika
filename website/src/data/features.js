// The single source for what the site claims. `state` decides the label:
//   server  built into the Authika server, not independently reviewed
//   demo    runs on one machine with fictional users
//   block   tested library code that the server does not use yet
// `doc` is the page in this repository that supports the claim.
export const states = {
  server: {
    name: "In the server",
    text: "Built into Authika. Most of it stays off until you configure it, and nobody independent has reviewed it yet.",
  },
  demo: {
    name: "Demo",
    text: "Runs on your own machine with fictional users, so you can try it and read the code.",
  },
  block: {
    name: "Building block",
    text: "Written and tested as a library. The server does not use it yet.",
  },
};

export const features = [
  { state: "server", name: "Hosted sign-in", text: "OpenID Connect with PKCE for every app, on a page that runs no scripts.", doc: "docs/sign-in-service.md" },
  { state: "server", name: "Sessions and tokens", text: "Short access tokens, rotating refresh tokens and sign-out started by an app.", doc: "docs/sign-in-service.md" },
  { state: "server", name: "Password reset by email", text: "Reset links and notices about new sign-ins. No mail provider has been tested with a live account.", doc: "docs/email-delivery.md" },
  { state: "server", name: "Move from Keycloak at first sign-in", text: "Accounts arrive one by one, and people keep their password.", doc: "docs/first-login.md" },
  { state: "server", name: "Health, metrics and traces", text: "Probes, Prometheus metrics and OpenTelemetry spans.", doc: "docs/tracing.md" },
  { state: "server", name: "Data retention", text: "Expiry with holds, run by a command with its own database role.", doc: "docs/privacy.md" },

  { state: "demo", name: "Front-end and mobile SDKs", text: "JavaScript, React, Vue, Angular, Android and iOS.", doc: "docs/oidc-demo.md" },
  { state: "demo", name: "Administration", text: "Users and clients of a realm, with a Terraform provider.", doc: "docs/m1-admin.md" },
  { state: "demo", name: "Keycloak import planning", text: "Dry run, conflicts and rollback on made-up exports.", doc: "docs/migration-compatibility.md" },
  { state: "demo", name: "Kubernetes", text: "A Helm chart and an operator for evaluation clusters.", doc: "docs/kubernetes.md" },
  { state: "demo", name: "Signed webhooks", text: "One delivery with a signature, retries and replay checks.", doc: "docs/m2-webhooks.md" },
  { state: "demo", name: "SCIM provisioning", text: "Create, change and disable accounts from a directory.", doc: "docs/scim.md" },

  { state: "block", name: "Passkeys and one-time codes", text: "Second factors, step-up and recovery.", doc: "docs/m2-passkeys.md" },
  { state: "block", name: "SAML and LDAP", text: "Sign-in through a company directory.", doc: "docs/m2-saml.md" },
  { state: "block", name: "Organizations and roles", text: "Members, roles, approvals and delegated administration.", doc: "docs/m4-organizations.md" },
  { state: "block", name: "Branding and custom domains", text: "Themes, logos and translations for the sign-in page.", doc: "docs/m4-branding.md" },
  { state: "block", name: "Audit and analytics", text: "A journal per realm, with security signals on top.", doc: "docs/m4-audit.md" },
  { state: "block", name: "Agents and plugins", text: "Identities for software agents, and WebAssembly plugins in a sandbox.", doc: "docs/agent-identities.md" },
];
