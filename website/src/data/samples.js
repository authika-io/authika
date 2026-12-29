// Taken from the README of each SDK's main branch on 2026-12-29.
export const samples = [
  { id: "node", name: "Node.js", lang: "js", repo: "authika-node", code: `import { backend } from "@authika/node";

const client = backend({
  issuer: "https://login.example.com/realms/demo",
  audience: "web",
});

// When the sign-in starts, keep this with the transaction.
const complete = client.callback(expectedNonce);

// In the callback, after the state and PKCE checks.
const { issuer, sub } = await complete(tokens.id_token, tokens.access_token);` },
  { id: "python", name: "Python", lang: "python", repo: "authika-python", code: `from authika import Client

client = Client("https://login.example.com/realms/demo", "web")

# When the sign-in starts, keep this with the transaction.
login = client.login(nonce)

# In the callback, after the state and PKCE checks.
identity = login.verify(id_token, access_token)
print(identity.issuer, identity.subject)` },
  { id: "go", name: "Go", lang: "go", repo: "authika-go", code: `client, err := authika.New("https://login.example.com/realms/demo", "web")
if err != nil { return err }

// When the sign-in starts, keep this with the transaction.
complete, err := client.Callback(expectedNonce)
if err != nil { return err }

// In the callback, after the state and PKCE checks.
identity, err := complete(request.Context(), idToken, accessToken)
if err != nil { return err }` },
  { id: "php", name: "PHP", lang: "php", repo: "authika-php", code: `<?php
use Authika\\Client;

$client = new Client('https://login.example.com/realms/demo', 'web');

// In the callback, after the state and PKCE checks.
$identity = $client->login($pendingNonce)
    ->verify($tokens['id_token'], $tokens['access_token']);

echo $identity->issuer, ' ', $identity->subject;` },
  { id: "java", name: "Java", lang: "java", repo: "authika-java", code: `Client client = new Client("https://login.example.com/realms/demo", "web");

// When the sign-in starts, keep this with the transaction.
Login pending = client.login(expectedNonce);

// In the callback, after the state and PKCE checks.
Identity identity = pending.verify(idToken, accessToken);` },
  { id: "rust", name: "Rust", lang: "rust", repo: "authika-rust", code: `use authika::Client;

let client = Client::new("https://login.example.com/realms/demo", "web")?;

// When the sign-in starts, keep this with the transaction.
let login = client.login(nonce)?;

// In the callback, after the state, issuer and PKCE checks.
let identity = login.complete(id_token, access_token)?;
println!("{} at {}", identity.subject(), identity.issuer());` },
];
