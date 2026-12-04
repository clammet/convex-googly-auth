import { base64UrlToBytes } from "../component/shared.js";
import type { OAuthProfile } from "../component/oauthProfile.js";

export type AdditionalOAuthProvider = "discord" | "twitch";

interface OAuthClientCredentials {
  clientId: string;
  clientSecret: string;
}

const TWITCH_CLAIMS = {
  email: null,
  email_verified: null,
  picture: null,
  preferred_username: null,
};

export const providerEndpoints = {
  discord: {
    authorization: "https://discord.com/oauth2/authorize",
    token: "https://discord.com/api/v10/oauth2/token",
  },
  twitch: {
    authorization: "https://id.twitch.tv/oauth2/authorize",
    token: "https://id.twitch.tv/oauth2/token",
  },
};

export function providerCredentials(
  provider: AdditionalOAuthProvider,
): OAuthClientCredentials | null {
  const clientId =
    provider === "discord"
      ? process.env.AUTH_DISCORD_ID
      : process.env.AUTH_TWITCH_ID;
  const clientSecret =
    provider === "discord"
      ? process.env.AUTH_DISCORD_SECRET
      : process.env.AUTH_TWITCH_SECRET;
  return clientId && clientSecret ? { clientId, clientSecret } : null;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function decodeJwtPayload(
  token: string,
): Record<string, unknown> | null {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const decoded = base64UrlToBytes(parts[1]);
    if (decoded === null) return null;
    const value: unknown = JSON.parse(new TextDecoder().decode(decoded));
    return isRecord(value) ? value : null;
  } catch {
    return null;
  }
}

export function oidcClaims(
  token: string,
  issuers: string[],
  audience: string,
  nonce?: string,
): (Record<string, unknown> & { sub: string }) | null {
  const claims = decodeJwtPayload(token);
  if (
    claims === null ||
    typeof claims.iss !== "string" ||
    !issuers.includes(claims.iss) ||
    claims.aud !== audience ||
    typeof claims.exp !== "number" ||
    claims.exp * 1000 <= Date.now() ||
    typeof claims.sub !== "string" ||
    claims.sub.length === 0 ||
    (nonce !== undefined && claims.nonce !== nonce)
  ) {
    return null;
  }
  return { ...claims, sub: claims.sub };
}

export function optionalString(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

export function authorizationUrl(
  provider: AdditionalOAuthProvider,
  clientId: string,
  redirectUri: string,
  state: string,
  nonce: string,
  requestEmail: boolean,
): URL {
  const url = new URL(providerEndpoints[provider].authorization);
  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: "code",
    state,
  });
  if (provider === "discord") {
    params.set("scope", requestEmail ? "identify email" : "identify");
  } else {
    params.set("scope", requestEmail ? "openid user:read:email" : "openid");
    params.set("nonce", nonce);
    params.set(
      "claims",
      JSON.stringify({
        id_token: requestEmail
          ? TWITCH_CLAIMS
          : { picture: null, preferred_username: null },
      }),
    );
  }
  url.search = params.toString();
  return url;
}

export async function exchangeProviderCode(
  provider: AdditionalOAuthProvider,
  { clientId, clientSecret }: OAuthClientCredentials,
  code: string,
  redirectUri: string,
  nonce: string,
): Promise<OAuthProfile | null> {
  const verifiedEmailAt = Date.now();
  const response = await fetch(providerEndpoints[provider].token, {
    method: "POST",
    redirect: "error",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: clientId,
      client_secret: clientSecret,
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
    }),
  });
  if (!response.ok) return null;

  const tokens: unknown = await response.json();
  if (!isRecord(tokens)) return null;
  if (provider === "twitch") {
    if (typeof tokens.id_token !== "string") return null;
    // The token comes directly from Twitch's HTTPS token endpoint.
    const claims = oidcClaims(
      tokens.id_token,
      ["https://id.twitch.tv/oauth2"],
      clientId,
      nonce,
    );
    if (claims === null || !/^\d+$/.test(claims.sub)) return null;
    const picture = optionalString(claims.picture);
    return {
      provider,
      subject: claims.sub,
      name: optionalString(claims.preferred_username),
      picture: picture?.startsWith("https://static-cdn.jtvnw.net/")
        ? picture
        : undefined,
      email:
        claims.email_verified === true
          ? optionalString(claims.email)
          : undefined,
      verifiedEmailAt,
    };
  }

  if (typeof tokens.access_token !== "string") return null;
  const userResponse = await fetch("https://discord.com/api/v10/users/@me", {
    redirect: "error",
    headers: { Authorization: `Bearer ${tokens.access_token}` },
  });
  if (!userResponse.ok) return null;
  const user: unknown = await userResponse.json();
  if (
    !isRecord(user) ||
    typeof user.id !== "string" ||
    !/^\d+$/.test(user.id)
  ) {
    return null;
  }
  const avatar = optionalString(user.avatar);
  return {
    provider,
    subject: user.id,
    name: optionalString(user.global_name) ?? optionalString(user.username),
    picture:
      avatar && /^(?:a_)?[a-f0-9]+$/.test(avatar)
        ? `https://cdn.discordapp.com/avatars/${user.id}/${avatar}.png`
        : undefined,
    email: user.verified === true ? optionalString(user.email) : undefined,
    verifiedEmailAt,
  };
}
