import { z } from "zod";
import dotenv from "dotenv";

// Loads .env into process.env for local development. In production environments
// (Docker/CI/hosting) env vars typically come from the platform.
dotenv.config();

// Schema-based env validation makes startup fail fast and avoids "undefined"
// errors later in request handlers.
const envSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  PORT: z.coerce.number().default(3000),

  DATABASE_URL: z.url(),

  // JWT_SECRET is used for signing access tokens and also as part of refresh token hashing.
  JWT_SECRET: z.string().min(32),
  JWT_EXPIRES_IN: z.string(),
  REFRESH_TOKEN_EXPIRES_DAYS: z.coerce.number().int().min(1).max(365).default(30),

  // Optional: only required if you enable incoming webhooks.
  WEBHOOK_SECRET: z.preprocess(
    (val) => (typeof val === "string" && val.trim() === "" ? undefined : val),
    z.string().min(16).optional()
  ),

  GOOGLE_OAUTH_CLIENT_ID: z.string().optional(),
  GOOGLE_OAUTH_CLIENT_SECRET: z.string().optional(),
  GOOGLE_OAUTH_REDIRECT_URI: z.string().url().optional(),

  MICROSOFT_OAUTH_CLIENT_ID: z.string().optional(),
  MICROSOFT_OAUTH_CLIENT_SECRET: z.string().optional(),
  MICROSOFT_OAUTH_REDIRECT_URI: z.string().url().optional(),
  MICROSOFT_OAUTH_TENANT: z.string().default("common")
});

const parsed = envSchema.safeParse(process.env);

if (!parsed.success) {
  // It's better to crash on boot than to run in a partially-configured state.
  console.error("Invalid environment variables:", z.treeifyError(parsed.error));
  process.exit(1);
}

export const env = parsed.data;
