import { paginationOptsValidator } from "convex/server";
import { v } from "convex/values";
import { mutation, query } from "./_generated/server.js";
import type { MutationCtx, QueryCtx } from "./_generated/server.js";
import type { Doc, Id } from "./_generated/dataModel.js";
import { api } from "./_generated/api.js";
import { oauthProfile } from "./oauthProfile.js";
import {
  DEFAULT_SESSION_ABSOLUTE_TTL_MS,
  isSessionExpired,
  SESSION_ROTATION_GRACE_MS,
} from "./shared.js";

const CLEANUP_BATCH_SIZE = 256;

async function googleCredentialForIdentity(
  ctx: QueryCtx,
  identityId: Id<"identities">,
): Promise<Doc<"googleCredentials"> | null> {
  return await ctx.db
    .query("googleCredentials")
    .withIndex("by_identityId", (q) => q.eq("identityId", identityId))
    .first();
}

async function anonymousCredentialByClaimHash(
  ctx: QueryCtx,
  claimHash: string,
): Promise<Doc<"anonymousCredentials"> | null> {
  return await ctx.db
    .query("anonymousCredentials")
    .withIndex("by_claimHash", (q) => q.eq("claimHash", claimHash))
    .unique();
}

/**
 * An anonymous credential may only authorize or upgrade while its
 * identity has no provider credential and has not been
 * merged away. Without this guard, anyone who learned another user's claim
 * could keep using it as a permanent password-less way into the upgraded
 * account — the bug class this component exists to prevent.
 */
async function isClaimable(
  ctx: QueryCtx,
  credential: Doc<"anonymousCredentials">,
): Promise<boolean> {
  const identity = await ctx.db.get("identities", credential.identityId);
  if (identity === null || identity.mergedIntoId !== undefined) {
    return false;
  }
  return (
    (await googleCredentialForIdentity(ctx, credential.identityId)) === null &&
    (await ctx.db
      .query("providerCredentials")
      .withIndex("by_identityId_and_providerSubject", (q) =>
        q.eq("identityId", credential.identityId),
      )
      .first()) === null
  );
}

/** Delete an anonymous credential that must never authorize again. */
async function retireAnonymousCredential(
  ctx: MutationCtx,
  credential: Doc<"anonymousCredentials">,
): Promise<void> {
  await ctx.db.delete("anonymousCredentials", credential._id);
}

async function providerIdentity(
  ctx: QueryCtx,
  googleSubject: string | undefined,
  providerSubject: string | undefined,
): Promise<Id<"identities"> | null> {
  if (googleSubject !== undefined) {
    const google = await ctx.db
      .query("googleCredentials")
      .withIndex("by_googleSubject", (q) =>
        q.eq("googleSubject", googleSubject),
      )
      .unique();
    return google?.identityId ?? null;
  }
  if (providerSubject !== undefined) {
    const credential = await ctx.db
      .query("providerCredentials")
      .withIndex("by_providerSubject", (q) =>
        q.eq("providerSubject", providerSubject),
      )
      .unique();
    return credential?.identityId ?? null;
  }
  return null;
}

const verifiedEmailObservation = v.object({
  email: v.union(v.string(), v.null()),
  observedAt: v.number(),
});

function normalizeVerifiedEmail(value: string | null): string | undefined {
  const email = value?.trim().toLowerCase();
  return email && email.length <= 254 && /^[^@\s]+@[^@\s]+$/.test(email)
    ? email
    : undefined;
}

async function verifiedEmailIdentity(
  ctx: QueryCtx,
  email: string,
): Promise<Id<"identities"> | null> {
  const first = await ctx.db
    .query("verifiedEmails")
    .withIndex("by_email_and_identityId", (q) => q.eq("email", email))
    .first();
  if (first === null) return null;

  const conflict = await ctx.db
    .query("verifiedEmails")
    .withIndex("by_email_and_identityId", (q) =>
      q.eq("email", email).gt("identityId", first.identityId),
    )
    .first();
  return conflict === null ? first.identityId : null;
}

async function recordEmail(
  ctx: MutationCtx,
  credential: string,
  identityId: Id<"identities">,
  email: string | undefined,
  observedAt: number,
) {
  const existing = await ctx.db
    .query("verifiedEmails")
    .withIndex("by_credential", (q) => q.eq("credential", credential))
    .unique();
  if (existing === null) {
    await ctx.db.insert("verifiedEmails", {
      credential,
      identityId,
      email,
      observedAt,
    });
  } else if (existing.observedAt < observedAt) {
    await ctx.db.patch("verifiedEmails", existing._id, { email, observedAt });
  }
}

export const recordProviderEmail = mutation({
  args: {
    googleSubject: v.optional(v.string()),
    providerSubject: v.optional(v.string()),
    observation: verifiedEmailObservation,
  },
  returns: v.boolean(),
  handler: async (ctx, { googleSubject, providerSubject, observation }) => {
    const credential = googleSubject ?? providerSubject;
    if (credential === undefined) return false;
    const identityId = await providerIdentity(
      ctx,
      googleSubject,
      providerSubject,
    );
    if (identityId === null) return false;
    await recordEmail(
      ctx,
      credential,
      identityId,
      normalizeVerifiedEmail(observation.email),
      observation.observedAt,
    );
    return true;
  },
});

async function hasProviderCredential(
  ctx: QueryCtx,
  identityId: Id<"identities">,
  providerSubject: string | undefined,
): Promise<boolean> {
  if (providerSubject === undefined) {
    return (await googleCredentialForIdentity(ctx, identityId)) !== null;
  }
  const prefix = providerSubject.slice(0, providerSubject.indexOf("|") + 1);
  const credential = await ctx.db
    .query("providerCredentials")
    .withIndex("by_identityId_and_providerSubject", (q) =>
      q.eq("identityId", identityId).gte("providerSubject", prefix),
    )
    .first();
  return credential?.providerSubject.startsWith(prefix) === true;
}

export const googleEmailSeedPage = query({
  args: { paginationOpts: paginationOptsValidator },
  handler: async (ctx, { paginationOpts }) => {
    const { page, ...pagination } = await ctx.db
      .query("googleCredentials")
      .paginate(paginationOpts);
    return {
      ...pagination,
      page: await Promise.all(
        page.map(async ({ googleSubject }) => {
          const email = await ctx.db
            .query("verifiedEmails")
            .withIndex("by_credential", (q) =>
              q.eq("credential", googleSubject),
            )
            .unique();
          return {
            googleSubject,
            status:
              email === null
                ? ("unchecked" as const)
                : email.email === undefined
                  ? ("unverified" as const)
                  : ("seeded" as const),
          };
        }),
      ),
    };
  },
});

export const resolve = query({
  args: {
    googleSubject: v.optional(v.string()),
    providerSubject: v.optional(v.string()),
    claimHash: v.optional(v.string()),
  },
  returns: v.union(v.id("identities"), v.null()),
  handler: async (ctx, args) => {
    const { googleSubject, providerSubject, claimHash } = args;
    if (googleSubject !== undefined || providerSubject !== undefined) {
      return await providerIdentity(ctx, googleSubject, providerSubject);
    }
    if (claimHash === undefined) return null;
    const credential = await anonymousCredentialByClaimHash(ctx, claimHash);
    return credential !== null && (await isClaimable(ctx, credential))
      ? credential.identityId
      : null;
  },
});

const ensureResultValidator = v.object({
  identityId: v.id("identities"),
  created: v.boolean(),
  upgraded: v.boolean(),
  mergedFromId: v.union(v.id("identities"), v.null()),
});

/** Preserve established credentials and retire anonymous claims on upgrade. */
export const ensure = mutation({
  args: {
    googleSubject: v.optional(v.string()),
    providerSubject: v.optional(v.string()),
    claimHash: v.optional(v.string()),
    verifiedEmail: v.optional(verifiedEmailObservation),
    matchVerifiedEmail: v.optional(v.boolean()),
    now: v.number(),
  },
  returns: ensureResultValidator,
  handler: async (ctx, args) => {
    const { googleSubject, providerSubject, claimHash, verifiedEmail, now } =
      args;
    const credentialKey = googleSubject ?? providerSubject;

    if (credentialKey === undefined) {
      if (claimHash === undefined) {
        throw new Error("A provider credential or anonymous claim is required");
      }
      const credential = await anonymousCredentialByClaimHash(ctx, claimHash);
      if (credential !== null) {
        if (!(await isClaimable(ctx, credential))) {
          // A claim pointing at a Google-backed or merged identity predates
          // this schema's invariants (bad import). Retire it rather than
          // handing back the linked identity, then mint a fresh one below.
          await retireAnonymousCredential(ctx, credential);
        } else {
          await ctx.db.patch("identities", credential.identityId, {
            lastSeenAt: now,
          });
          return {
            identityId: credential.identityId,
            created: false,
            upgraded: false,
            mergedFromId: null,
          };
        }
      }
      const identityId = await ctx.db.insert("identities", {
        createdAt: now,
        lastSeenAt: now,
      });
      await ctx.db.insert("anonymousCredentials", { identityId, claimHash });
      return { identityId, created: true, upgraded: false, mergedFromId: null };
    }

    const existingIdentityId = await providerIdentity(
      ctx,
      googleSubject,
      providerSubject,
    );
    const email = normalizeVerifiedEmail(verifiedEmail?.email ?? null);
    const candidateIdentityId =
      existingIdentityId === null &&
      args.matchVerifiedEmail &&
      email !== undefined
        ? await verifiedEmailIdentity(ctx, email)
        : null;
    const matchedIdentityId =
      candidateIdentityId !== null &&
      !(await hasProviderCredential(ctx, candidateIdentityId, providerSubject))
        ? candidateIdentityId
        : null;
    const establishedIdentityId = existingIdentityId ?? matchedIdentityId;
    const claimCredential =
      claimHash === undefined
        ? null
        : await anonymousCredentialByClaimHash(ctx, claimHash);
    const claimableCredential =
      claimCredential !== null &&
      claimCredential.identityId !== establishedIdentityId &&
      (await isClaimable(ctx, claimCredential))
        ? claimCredential
        : null;

    const created =
      establishedIdentityId === null && claimableCredential === null;
    const identityId =
      establishedIdentityId ??
      claimableCredential?.identityId ??
      (await ctx.db.insert("identities", { createdAt: now, lastSeenAt: now }));
    if (!created) {
      await ctx.db.patch("identities", identityId, { lastSeenAt: now });
    }
    if (claimableCredential !== null) {
      await retireAnonymousCredential(ctx, claimableCredential);
    }
    if (existingIdentityId === null) {
      if (googleSubject !== undefined) {
        await ctx.db.insert("googleCredentials", { identityId, googleSubject });
      } else {
        await ctx.db.insert("providerCredentials", {
          identityId,
          providerSubject: credentialKey,
        });
      }
    }
    if (verifiedEmail !== undefined) {
      await recordEmail(
        ctx,
        credentialKey,
        identityId,
        email,
        verifiedEmail.observedAt,
      );
    }

    const mergedFromId =
      establishedIdentityId !== null
        ? (claimableCredential?.identityId ?? null)
        : null;
    if (mergedFromId !== null) {
      await ctx.db.patch("identities", mergedFromId, {
        mergedIntoId: identityId,
      });
    }
    return {
      identityId,
      created,
      upgraded: establishedIdentityId === null && claimableCredential !== null,
      mergedFromId,
    };
  },
});

export const createSession = mutation({
  args: {
    sessionToken: v.string(),
    refreshToken: v.optional(v.string()),
    googleSubject: v.optional(v.string()),
    profile: v.optional(oauthProfile),
    now: v.number(),
    absoluteTtlMs: v.optional(v.number()),
  },
  returns: v.null(),
  handler: async (ctx, args) => {
    if (
      args.profile === undefined &&
      (args.refreshToken === undefined || args.googleSubject === undefined)
    ) {
      throw new Error(
        "A session requires an OAuth profile or Google refresh token",
      );
    }
    await ctx.db.insert("authSessions", {
      profile: args.profile,
      sessionToken: args.sessionToken,
      refreshToken: args.refreshToken,
      googleSubject: args.googleSubject,
      createdAt: args.now,
      expiresAt:
        args.now + (args.absoluteTtlMs ?? DEFAULT_SESSION_ABSOLUTE_TTL_MS),
      lastUsedAt: args.now,
    });
    return null;
  },
});

/**
 * Find a session by its current token, or by its just-rotated-out previous
 * token while the rotation grace window is open. The grace path keeps a
 * refresh that raced a rotation (another tab) from being treated as invalid.
 */
async function sessionByPresentedToken(
  ctx: QueryCtx,
  presentedToken: string,
  now: number,
): Promise<Doc<"authSessions"> | null> {
  const current = await ctx.db
    .query("authSessions")
    .withIndex("by_sessionToken", (q) => q.eq("sessionToken", presentedToken))
    .unique();
  if (current !== null) {
    return current;
  }
  const rotated = await ctx.db
    .query("authSessions")
    .withIndex("by_previousSessionToken", (q) =>
      q.eq("previousSessionToken", presentedToken),
    )
    .unique();
  if (
    rotated === null ||
    rotated.rotatedAt === undefined ||
    now >= rotated.rotatedAt + SESSION_ROTATION_GRACE_MS
  ) {
    return null;
  }
  return rotated;
}

const activeSessionValidator = v.union(
  v.object({
    googleSubject: v.string(),
    refreshToken: v.string(),
    profile: v.optional(v.null()),
  }),
  v.object({
    profile: oauthProfile,
    googleSubject: v.optional(v.null()),
    refreshToken: v.optional(v.null()),
  }),
  v.null(),
);

export const getActiveSession = query({
  args: {
    sessionToken: v.string(),
    now: v.number(),
    idleTtlMs: v.optional(v.number()),
  },
  returns: activeSessionValidator,
  handler: async (ctx, args) => {
    const session = await sessionByPresentedToken(
      ctx,
      args.sessionToken,
      args.now,
    );
    if (
      session === null ||
      isSessionExpired(session, args.now, args.idleTtlMs)
    ) {
      return null;
    }
    if (session.profile !== undefined) return { profile: session.profile };
    if (
      session.googleSubject === undefined ||
      session.refreshToken === undefined
    ) {
      return null;
    }
    return {
      googleSubject: session.googleSubject,
      refreshToken: session.refreshToken,
    };
  },
});

/**
 * Slide the idle window and rotate the session token. Presenting the current
 * token installs `newSessionToken`; presenting the just-retired previous
 * token (a refresh that raced a rotation) only touches the session and hands
 * back the already-current token. Returns the token that is now current, or
 * null when the session is unknown or expired.
 */
export const rotateSession = mutation({
  args: {
    sessionToken: v.string(),
    newSessionToken: v.string(),
    now: v.number(),
    idleTtlMs: v.optional(v.number()),
  },
  returns: v.union(v.object({ sessionToken: v.string() }), v.null()),
  handler: async (ctx, args) => {
    const session = await sessionByPresentedToken(
      ctx,
      args.sessionToken,
      args.now,
    );
    if (session === null) {
      return null;
    }
    if (isSessionExpired(session, args.now, args.idleTtlMs)) {
      await ctx.db.delete("authSessions", session._id);
      return null;
    }
    if (session.sessionToken !== args.sessionToken) {
      await ctx.db.patch("authSessions", session._id, {
        lastUsedAt: args.now,
      });
      return { sessionToken: session.sessionToken };
    }
    await ctx.db.patch("authSessions", session._id, {
      sessionToken: args.newSessionToken,
      previousSessionToken: session.sessionToken,
      rotatedAt: args.now,
      lastUsedAt: args.now,
    });
    return { sessionToken: args.newSessionToken };
  },
});

export const removeSession = mutation({
  args: { sessionToken: v.string(), now: v.number() },
  returns: v.union(
    v.object({ refreshToken: v.optional(v.string()) }),
    v.null(),
  ),
  handler: async (ctx, args) => {
    const session = await sessionByPresentedToken(
      ctx,
      args.sessionToken,
      args.now,
    );
    if (session === null) {
      return null;
    }
    await ctx.db.delete("authSessions", session._id);
    return session.refreshToken === undefined
      ? {}
      : { refreshToken: session.refreshToken };
  },
});

/**
 * Google only returns a refresh token on the first consent. Returning users
 * reuse the newest live session's refresh token for their new session.
 */
export const latestRefreshTokenForSubject = query({
  args: {
    googleSubject: v.string(),
    now: v.number(),
    idleTtlMs: v.optional(v.number()),
  },
  returns: v.union(v.object({ refreshToken: v.string() }), v.null()),
  handler: async (ctx, args) => {
    const sessions = ctx.db
      .query("authSessions")
      .withIndex("by_googleSubject", (q) =>
        q.eq("googleSubject", args.googleSubject),
      )
      .order("desc");
    let inspected = 0;
    for await (const session of sessions) {
      if (
        session.refreshToken !== undefined &&
        !isSessionExpired(session, args.now, args.idleTtlMs)
      ) {
        return { refreshToken: session.refreshToken };
      }
      inspected += 1;
      if (inspected >= 32) {
        break;
      }
    }
    return null;
  },
});

/**
 * Deletes sessions past their absolute deadline. Idle-expired sessions are
 * already refused by every read path and get removed here once their
 * absolute deadline passes. Call this from an app cron.
 */
export const cleanupExpiredSessions = mutation({
  args: { now: v.number() },
  returns: v.number(),
  handler: async (ctx, args) => {
    const expired = await ctx.db
      .query("authSessions")
      .withIndex("by_expiresAt", (q) => q.lt("expiresAt", args.now))
      .take(CLEANUP_BATCH_SIZE);
    for (const session of expired) {
      await ctx.db.delete("authSessions", session._id);
    }
    if (expired.length === CLEANUP_BATCH_SIZE) {
      await ctx.scheduler.runAfter(0, api.lib.cleanupExpiredSessions, {
        now: args.now,
      });
    }
    return expired.length;
  },
});
