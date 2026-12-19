export type Realm = "east" | "west";
type Result<T> = T | Promise<T>;

export interface TokenResponse {
  token_type: "Bearer";
  access_token: string;
  refresh_token: string;
  /** Required on initial exchange. Rotation may omit it. */
  id_token?: string;
}

export interface Verification {
  issuer: string;
  audience: string;
  nonce: string;
  algorithm: "RS256";
}

export interface VerifiedClaims {
  iss: string;
  aud: string;
  nonce: string;
  sub: string;
  exp: number;
}

export interface DemoOptions {
  realm: Realm;
  storage?: Pick<Storage, "getItem" | "setItem" | "removeItem">;
  exchange(endpoint: string, form: URLSearchParams): Result<TokenResponse>;
  /** Throw if the signature or any expected claim fails verification. */
  verifyIdToken(token: string, expected: Verification): Result<VerifiedClaims>;
  userinfo(endpoint: string, accessToken: string): Result<{ sub: string } | null>;
  revoke(endpoint: string, accessToken: string): Result<boolean>;
}

export interface Session {
  readonly subject: string;
  /** Unavailable during rotation, after failed rotation and once logout begins. */
  readonly accessToken: string | undefined;
  readonly refresh: () => Promise<string>;
  readonly status: () => Promise<boolean>;
  readonly logout: () => Promise<void>;
}

export interface DemoClient {
  authorize(): Promise<string>;
  callback(href: string): Promise<Session>;
}

export function demoClient(options: DemoOptions): DemoClient;
