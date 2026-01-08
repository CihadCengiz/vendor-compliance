"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.env = void 0;
const zod_1 = require("zod");
const dotenv_1 = __importDefault(require("dotenv"));
// Loads .env into process.env for local development. In production environments
// (Docker/CI/hosting) env vars typically come from the platform.
dotenv_1.default.config();
// Schema-based env validation makes startup fail fast and avoids "undefined"
// errors later in request handlers.
const envSchema = zod_1.z.object({
    NODE_ENV: zod_1.z.enum(["development", "test", "production"]).default("development"),
    PORT: zod_1.z.coerce.number().default(3000),
    DATABASE_URL: zod_1.z.url(),
    // JWT_SECRET is used for signing access tokens and also as part of refresh token hashing.
    JWT_SECRET: zod_1.z.string().min(32),
    JWT_EXPIRES_IN: zod_1.z.string(),
    REFRESH_TOKEN_EXPIRES_DAYS: zod_1.z.coerce.number().int().min(1).max(365).default(30),
    // Optional: only required if you enable incoming webhooks.
    WEBHOOK_SECRET: zod_1.z.preprocess((val) => (typeof val === "string" && val.trim() === "" ? undefined : val), zod_1.z.string().min(16).optional()),
    GOOGLE_OAUTH_CLIENT_ID: zod_1.z.string().optional(),
    GOOGLE_OAUTH_CLIENT_SECRET: zod_1.z.string().optional(),
    GOOGLE_OAUTH_REDIRECT_URI: zod_1.z.string().url().optional(),
    MICROSOFT_OAUTH_CLIENT_ID: zod_1.z.string().optional(),
    MICROSOFT_OAUTH_CLIENT_SECRET: zod_1.z.string().optional(),
    MICROSOFT_OAUTH_REDIRECT_URI: zod_1.z.string().url().optional(),
    MICROSOFT_OAUTH_TENANT: zod_1.z.string().default("common")
});
const parsed = envSchema.safeParse(process.env);
if (!parsed.success) {
    // It's better to crash on boot than to run in a partially-configured state.
    console.error("Invalid environment variables:", zod_1.z.treeifyError(parsed.error));
    process.exit(1);
}
exports.env = parsed.data;
//# sourceMappingURL=env.js.map