import jwt, { type Secret, type SignOptions } from "jsonwebtoken";
import { env } from "../config/env";
import { Role } from "@prisma/client";

// What we store inside access tokens. Keeping organizationId here makes tenant scoping
// fast and consistent across every request.
export interface AuthTokenPayload {
  userId: string;
  organizationId: string;
  role: Role;
}

// Creates a short-lived access token. Refresh tokens handle session longevity.
export function signAccessToken(payload: AuthTokenPayload): string {
  return jwt.sign(payload, env.JWT_SECRET as Secret, {
    expiresIn: env.JWT_EXPIRES_IN as SignOptions["expiresIn"]
  });
}

// Verifies token signature and returns the typed payload. Any failure should be treated
// as "unauthenticated" (expired, malformed, wrong secret, etc.).
export function verifyAccessToken(token: string): AuthTokenPayload {
  return jwt.verify(token, env.JWT_SECRET as Secret) as AuthTokenPayload;
}
