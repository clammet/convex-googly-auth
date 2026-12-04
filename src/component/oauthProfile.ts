import { v } from "convex/values";
import type { Infer } from "convex/values";

export const oauthProvider = v.union(
  v.literal("google"),
  v.literal("discord"),
  v.literal("twitch"),
);

export const oauthProfile = v.object({
  provider: oauthProvider,
  subject: v.string(),
  name: v.optional(v.string()),
  picture: v.optional(v.string()),
  email: v.optional(v.string()),
  verifiedEmailAt: v.number(),
});

export type OAuthProvider = Infer<typeof oauthProvider>;
export type OAuthProfile = Infer<typeof oauthProfile>;

export const GOOGLE_ISSUER = "https://accounts.google.com";
export const SESSION_AUDIENCE = "googly-auth";
