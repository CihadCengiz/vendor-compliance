import { Router } from "express";
import crypto from "crypto";
import { z } from "zod";
import { Role } from "@prisma/client";
import { prisma } from "../db/prisma";
import { env } from "../config/env";
import { hashPassword, verifyPassword } from "../utils/password";
import { signAccessToken } from "../utils/jwt";
import { rateLimit } from "../middleware/rateLimit";
import { authenticate, AuthenticatedRequest } from "../middleware/authenticate";
import { sendError } from "../utils/apiError";

// Authentication routes:
// - email/password login
// - refresh token rotation
// - Google + Microsoft OAuth login (state-protected)
const router = Router();

const OAUTH_PROVIDER = {
    GOOGLE: "GOOGLE",
    MICROSOFT: "MICROSOFT"
} as const;

type OauthProviderValue = (typeof OAUTH_PROVIDER)[keyof typeof OAUTH_PROVIDER];

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
    if (!cookieHeader) return {};

    const out: Record<string, string> = {};
    for (const part of cookieHeader.split(";")) {
        const idx = part.indexOf("=");
        if (idx === -1) continue;
        const key = part.slice(0, idx).trim();
        const val = part.slice(idx + 1).trim();
        if (!key) continue;
        out[key] = decodeURIComponent(val);
    }
    return out;
}

function setHttpOnlyCookie(
    res: { setHeader: (name: string, value: string) => unknown },
    name: string,
    value: string,
    options: { maxAgeSeconds: number }
) {
    // We only use this cookie to store OAuth "state". It’s HttpOnly so browser JS can't read it,
    // and SameSite=Lax to reduce CSRF risk during normal navigation.
    const secure = env.NODE_ENV === "production" ? "; Secure" : "";
    const cookie = `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${options.maxAgeSeconds}${secure}`;
    res.setHeader("Set-Cookie", cookie);
}

function buildOrganizationNameFromEmail(email: string): string {
    // This is a convenience for "first login creates tenant" flows.
    const at = email.lastIndexOf("@");
    if (at === -1) return "New Organization";
    const domain = email.slice(at + 1).trim();
    if (!domain) return "New Organization";

    const base = domain.split(".")[0] ?? "";
    const cleaned = base.replace(/[^a-zA-Z0-9-]/g, "").trim();
    if (!cleaned) return "New Organization";

    return `${cleaned.charAt(0).toUpperCase()}${cleaned.slice(1)} Organization`;
}

async function exchangeCodeForToken(url: string, body: URLSearchParams) {
    // OAuth token exchange: server-to-server POST with the authorization code.
    const resp = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body
    });

    if (!resp.ok) {
        throw new Error(`OAuth token exchange failed (${resp.status})`);
    }

    return (await resp.json()) as { access_token?: string; token_type?: string };
}

async function fetchJsonWithBearer<T>(url: string, accessToken: string): Promise<T> {
    // Small helper used by both Google and Microsoft flows.
    const resp = await fetch(url, {
        headers: { authorization: `Bearer ${accessToken}` }
    });

    if (!resp.ok) {
        throw new Error(`OAuth user fetch failed (${resp.status})`);
    }

    return (await resp.json()) as T;
}

async function issueTokensForUser(user: { id: string; role: Role; organizationId: string }) {
    // One active refresh token per user (for the demo). New login revokes existing tokens.
    const refresh = createRefreshToken();

    await prisma.$transaction(async (tx) => {
        await tx.refreshToken.updateMany({
            where: { userId: user.id, revokedAt: null },
            data: { revokedAt: new Date() }
        });

        await tx.refreshToken.create({
            data: {
                tokenHash: refresh.tokenHash,
                userId: user.id,
                expiresAt: refresh.expiresAt
            }
        });
    });

    const accessToken = signAccessToken({
        userId: user.id,
        organizationId: user.organizationId,
        role: user.role
    });

    return { accessToken, refreshToken: refresh.token };
}

async function loginWithOauth(provider: OauthProviderValue, providerAccountId: string, email: string) {
    // OAuth linking rules:
    // 1) if providerAccountId already linked -> log that user in
    // 2) else if a user exists with the same email -> link and log in
    // 3) else create org + admin user + link and log in
    const result = await prisma.$transaction(async (tx) => {
        const existingOauth = await tx.oauthAccount.findUnique({
            where: { provider_providerAccountId: { provider, providerAccountId } },
            select: { userId: true }
        });

        if (existingOauth) {
            const user = await tx.user.findUnique({
                where: { id: existingOauth.userId },
                select: { id: true, role: true, organizationId: true }
            });

            if (!user) {
                throw new Error("OAuth account is linked to a missing user");
            }

            await tx.oauthAccount.update({
                where: { provider_providerAccountId: { provider, providerAccountId } },
                data: { email }
            });

            return user;
        }

        const existingUser = await tx.user.findUnique({
            where: { email },
            select: { id: true, role: true, organizationId: true }
        });

        if (existingUser) {
            await tx.oauthAccount.create({
                data: {
                    provider,
                    providerAccountId,
                    email,
                    userId: existingUser.id
                }
            });

            return existingUser;
        }

        const organization = await tx.organization.create({
            data: { name: buildOrganizationNameFromEmail(email) }
        });

        const randomPassword = crypto.randomBytes(48).toString("base64url");
        const passwordHash = await hashPassword(randomPassword);

        const user = await tx.user.create({
            data: {
                email,
                passwordHash,
                role: Role.ADMIN,
                organizationId: organization.id
            },
            select: { id: true, role: true, organizationId: true }
        });

        await tx.oauthAccount.create({
            data: {
                provider,
                providerAccountId,
                email,
                userId: user.id
            }
        });

        return user;
    });

    return issueTokensForUser(result);
}

router.get("/oauth/google/authorize", async (_req, res) => {
    if (!env.GOOGLE_OAUTH_CLIENT_ID || !env.GOOGLE_OAUTH_CLIENT_SECRET || !env.GOOGLE_OAUTH_REDIRECT_URI) {
        return sendError(res, 501, "OAUTH_NOT_CONFIGURED", "Google OAuth is not configured");
    }

    // `state` prevents login CSRF. We store it in an HttpOnly cookie and verify it on callback.
    const state = crypto.randomBytes(24).toString("base64url");
    setHttpOnlyCookie(res, "oauth_state_google", state, { maxAgeSeconds: 10 * 60 });

    const params = new URLSearchParams({
        client_id: env.GOOGLE_OAUTH_CLIENT_ID,
        redirect_uri: env.GOOGLE_OAUTH_REDIRECT_URI,
        response_type: "code",
        scope: "openid email profile",
        state
    });

    res.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`);
});

router.get("/oauth/google/callback", async (req, res) => {
    const error = typeof req.query.error === "string" ? req.query.error : undefined;
    const code = typeof req.query.code === "string" ? req.query.code : undefined;
    const state = typeof req.query.state === "string" ? req.query.state : undefined;

    if (error) {
        return sendError(res, 401, "OAUTH_ERROR", "Google OAuth failed", { error });
    }

    if (!code || !state) {
        return sendError(res, 400, "VALIDATION_ERROR", "Missing OAuth callback parameters");
    }

    if (!env.GOOGLE_OAUTH_CLIENT_ID || !env.GOOGLE_OAUTH_CLIENT_SECRET || !env.GOOGLE_OAUTH_REDIRECT_URI) {
        return sendError(res, 501, "OAUTH_NOT_CONFIGURED", "Google OAuth is not configured");
    }

    const cookies = parseCookies(req.headers.cookie);
    if (cookies.oauth_state_google !== state) {
        return sendError(res, 401, "OAUTH_STATE_MISMATCH", "Invalid OAuth state");
    }

    try {
        // Exchange code -> access token, then fetch profile (OpenID Connect userinfo).
        const token = await exchangeCodeForToken(
            "https://oauth2.googleapis.com/token",
            new URLSearchParams({
                code,
                client_id: env.GOOGLE_OAUTH_CLIENT_ID,
                client_secret: env.GOOGLE_OAUTH_CLIENT_SECRET,
                redirect_uri: env.GOOGLE_OAUTH_REDIRECT_URI,
                grant_type: "authorization_code"
            })
        );

        if (!token.access_token) {
            return sendError(res, 401, "OAUTH_ERROR", "Google token exchange failed");
        }

        const userInfo = await fetchJsonWithBearer<{ sub?: string; email?: string }>(
            "https://openidconnect.googleapis.com/v1/userinfo",
            token.access_token
        );

        if (!userInfo.sub || !userInfo.email) {
            return sendError(res, 401, "OAUTH_ERROR", "Google did not return required user info");
        }

        const { accessToken, refreshToken } = await loginWithOauth(
            OAUTH_PROVIDER.GOOGLE,
            userInfo.sub,
            userInfo.email
        );

        res.json({ token: accessToken, accessToken, refreshToken });
    } catch {
        return sendError(res, 401, "OAUTH_ERROR", "Google OAuth failed");
    }
});

router.get("/oauth/microsoft/authorize", async (_req, res) => {
    if (!env.MICROSOFT_OAUTH_CLIENT_ID || !env.MICROSOFT_OAUTH_REDIRECT_URI) {
        return sendError(res, 501, "OAUTH_NOT_CONFIGURED", "Microsoft OAuth is not configured");
    }

    // Same state pattern as Google.
    const state = crypto.randomBytes(24).toString("base64url");
    setHttpOnlyCookie(res, "oauth_state_microsoft", state, { maxAgeSeconds: 10 * 60 });

    const base = `https://login.microsoftonline.com/${encodeURIComponent(env.MICROSOFT_OAUTH_TENANT)}/oauth2/v2.0/authorize`;
    const params = new URLSearchParams({
        client_id: env.MICROSOFT_OAUTH_CLIENT_ID,
        redirect_uri: env.MICROSOFT_OAUTH_REDIRECT_URI,
        response_type: "code",
        response_mode: "query",
        scope: "openid profile email User.Read",
        state
    });

    res.redirect(`${base}?${params.toString()}`);
});

router.get("/oauth/microsoft/callback", async (req, res) => {
    const error = typeof req.query.error === "string" ? req.query.error : undefined;
    const code = typeof req.query.code === "string" ? req.query.code : undefined;
    const state = typeof req.query.state === "string" ? req.query.state : undefined;

    if (error) {
        return sendError(res, 401, "OAUTH_ERROR", "Microsoft OAuth failed", { error });
    }

    if (!code || !state) {
        return sendError(res, 400, "VALIDATION_ERROR", "Missing OAuth callback parameters");
    }

    if (!env.MICROSOFT_OAUTH_CLIENT_ID || !env.MICROSOFT_OAUTH_CLIENT_SECRET || !env.MICROSOFT_OAUTH_REDIRECT_URI) {
        return sendError(res, 501, "OAUTH_NOT_CONFIGURED", "Microsoft OAuth is not configured");
    }

    const cookies = parseCookies(req.headers.cookie);
    if (cookies.oauth_state_microsoft !== state) {
        return sendError(res, 401, "OAUTH_STATE_MISMATCH", "Invalid OAuth state");
    }

    try {
        // Microsoft: code -> token -> call Graph /me to get user identity.
        const tokenUrl = `https://login.microsoftonline.com/${encodeURIComponent(env.MICROSOFT_OAUTH_TENANT)}/oauth2/v2.0/token`;
        const token = await exchangeCodeForToken(
            tokenUrl,
            new URLSearchParams({
                code,
                client_id: env.MICROSOFT_OAUTH_CLIENT_ID,
                client_secret: env.MICROSOFT_OAUTH_CLIENT_SECRET,
                redirect_uri: env.MICROSOFT_OAUTH_REDIRECT_URI,
                grant_type: "authorization_code"
            })
        );

        if (!token.access_token) {
            return sendError(res, 401, "OAUTH_ERROR", "Microsoft token exchange failed");
        }

        const profile = await fetchJsonWithBearer<{ id?: string; mail?: string | null; userPrincipalName?: string }>(
            "https://graph.microsoft.com/v1.0/me",
            token.access_token
        );

        const email = (profile.mail ?? profile.userPrincipalName ?? "").trim();
        if (!profile.id || !email) {
            return sendError(res, 401, "OAUTH_ERROR", "Microsoft did not return required user info");
        }

        const { accessToken, refreshToken } = await loginWithOauth(
            OAUTH_PROVIDER.MICROSOFT,
            profile.id,
            email
        );

        res.json({ token: accessToken, accessToken, refreshToken });
    } catch {
        return sendError(res, 401, "OAUTH_ERROR", "Microsoft OAuth failed");
    }
});

function hashRefreshToken(token: string): string {
    // Store refresh tokens hashed so a database leak doesn't directly leak live sessions.
    return crypto
        .createHash("sha256")
        .update(`${token}.${env.JWT_SECRET}`)
        .digest("hex");
}

function createRefreshToken() {
    // Refresh token itself is random; only a hash is persisted.
    const token = crypto.randomBytes(48).toString("base64url");
    const tokenHash = hashRefreshToken(token);
    const expiresAt = new Date(
        Date.now() + env.REFRESH_TOKEN_EXPIRES_DAYS * 24 * 60 * 60 * 1000
    );

    return { token, tokenHash, expiresAt };
}

const loginRateLimit = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10
});

/* ---------------- REGISTER ---------------- */

const registerSchema = z.object({
    email: z.email(),
    password: z.string().min(8),
    organizationName: z.string().min(1)
});

router.post("/register", async (req, res) => {
    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
        return sendError(res, 400, "VALIDATION_ERROR", "Invalid request body", z.treeifyError(parsed.error));
    }

    // Register creates a new tenant + initial admin.
    const { email, password, organizationName } = parsed.data;

    const existingUser = await prisma.user.findUnique({ where: { email } });
    if (existingUser) {
        return sendError(res, 409, "CONFLICT", "Email already in use");
    }

    const passwordHash = await hashPassword(password);
    const refresh = createRefreshToken();

    const { user, organization } = await prisma.$transaction(async (tx) => {
        const organization = await tx.organization.create({
            data: { name: organizationName }
        });

        const user = await tx.user.create({
            data: {
                email,
                passwordHash,
                role: Role.ADMIN,
                organizationId: organization.id
            }
        });

        await tx.refreshToken.create({
            data: {
                tokenHash: refresh.tokenHash,
                userId: user.id,
                expiresAt: refresh.expiresAt
            }
        });

        return { user, organization };
    });

    const accessToken = signAccessToken({
        userId: user.id,
        organizationId: organization.id,
        role: user.role
    });

    res.status(201).json({ token: accessToken, accessToken, refreshToken: refresh.token });
});

/* ---------------- LOGIN ---------------- */

const loginSchema = z.object({
    email: z.email(),
    password: z.string()
});

router.post("/login", loginRateLimit, async (req, res) => {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
        return sendError(res, 400, "VALIDATION_ERROR", "Invalid request body", z.treeifyError(parsed.error));
    }

    const { email, password } = parsed.data;

    // We return generic "Invalid credentials" for both user-not-found and wrong-password
    // to avoid leaking which emails exist.
    const user = await prisma.user.findUnique({ where: { email } });
    if (!user) {
        return sendError(res, 401, "UNAUTHENTICATED", "Invalid credentials");
    }

    const validPassword = await verifyPassword(password, user.passwordHash);
    if (!validPassword) {
        return sendError(res, 401, "UNAUTHENTICATED", "Invalid credentials");
    }

    const refresh = createRefreshToken();

    await prisma.$transaction(async (tx) => {
        await tx.refreshToken.updateMany({
            where: { userId: user.id, revokedAt: null },
            data: { revokedAt: new Date() }
        });

        await tx.refreshToken.create({
            data: {
                tokenHash: refresh.tokenHash,
                userId: user.id,
                expiresAt: refresh.expiresAt
            }
        });
    });

    const accessToken = signAccessToken({
        userId: user.id,
        organizationId: user.organizationId,
        role: user.role
    });

    res.json({ token: accessToken, accessToken, refreshToken: refresh.token });
});

const refreshSchema = z.object({
    refreshToken: z.string().min(20)
});

router.post("/refresh", async (req, res) => {
    const parsed = refreshSchema.safeParse(req.body);
    if (!parsed.success) {
        return sendError(res, 400, "VALIDATION_ERROR", "Invalid request body", z.treeifyError(parsed.error));
    }

    const tokenHash = hashRefreshToken(parsed.data.refreshToken);

    // Refresh token rotation:
    // - revoke the old token
    // - mint a new one
    // - return a new access token
    const token = await prisma.refreshToken.findUnique({
        where: { tokenHash },
        select: {
            tokenHash: true,
            userId: true,
            expiresAt: true,
            revokedAt: true,
            user: { select: { id: true, role: true, organizationId: true } }
        }
    });

    if (!token || !token.user) {
        return sendError(res, 401, "UNAUTHENTICATED", "Invalid refresh token");
    }

    if (token.revokedAt) {
        await prisma.refreshToken.updateMany({
            where: { userId: token.userId, revokedAt: null },
            data: { revokedAt: new Date() }
        });
        return sendError(res, 401, "UNAUTHENTICATED", "Refresh token revoked");
    }

    if (token.expiresAt.getTime() <= Date.now()) {
        return sendError(res, 401, "UNAUTHENTICATED", "Refresh token expired");
    }

    const nextRefresh = createRefreshToken();

    await prisma.$transaction(async (tx) => {
        await tx.refreshToken.update({
            where: { tokenHash: token.tokenHash },
            data: { revokedAt: new Date(), replacedByTokenHash: nextRefresh.tokenHash }
        });

        await tx.refreshToken.create({
            data: {
                tokenHash: nextRefresh.tokenHash,
                userId: token.userId,
                expiresAt: nextRefresh.expiresAt
            }
        });
    });

    const accessToken = signAccessToken({
        userId: token.user.id,
        organizationId: token.user.organizationId,
        role: token.user.role
    });

    res.json({ token: accessToken, accessToken, refreshToken: nextRefresh.token });
});

router.post("/logout", async (req, res) => {
    const parsed = refreshSchema.safeParse(req.body);
    if (!parsed.success) {
        return sendError(res, 400, "VALIDATION_ERROR", "Invalid request body", z.treeifyError(parsed.error));
    }

    const tokenHash = hashRefreshToken(parsed.data.refreshToken);

    // Log out simply revokes the provided refresh token.
    await prisma.refreshToken.updateMany({
        where: { tokenHash, revokedAt: null },
        data: { revokedAt: new Date() }
    });

    res.status(204).send();
});

router.get("/me", authenticate, async (req: AuthenticatedRequest, res) => {
    const auth = req.auth;
    if (!auth) {
        return sendError(res, 401, "UNAUTHENTICATED", "Unauthenticated");
    }

    // Always scope by organizationId so tokens from one tenant can't read another tenant’s users.
    const user = await prisma.user.findFirst({
        where: { id: auth.userId, organizationId: auth.organizationId },
        select: {
            id: true,
            email: true,
            role: true,
            organization: { select: { id: true, name: true } }
        }
    });

    if (!user) {
        return sendError(res, 401, "UNAUTHENTICATED", "Unauthenticated");
    }

    res.json({ user });
});

export default router;
