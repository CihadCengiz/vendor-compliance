"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.rateLimit = rateLimit;
const apiError_1 = require("../utils/apiError");
// Tiny in-memory rate limiter. This is not meant for horizontally-scaled production
// by itself, but it demonstrates the contract and error behavior we'd want.
function rateLimit(options) {
    const hits = new Map();
    const keyGenerator = options.keyGenerator ?? ((req) => req.ip ?? "unknown");
    return (req, res, next) => {
        const key = keyGenerator(req);
        const now = Date.now();
        const existing = hits.get(key);
        if (!existing || existing.resetAt <= now) {
            hits.set(key, { count: 1, resetAt: now + options.windowMs });
            return next();
        }
        if (existing.count >= options.max) {
            const retryAfterSeconds = Math.max(1, Math.ceil((existing.resetAt - now) / 1000));
            res.setHeader("Retry-After", String(retryAfterSeconds));
            return (0, apiError_1.sendError)(res, 429, "RATE_LIMITED", "Too many requests", {
                retryAfterSeconds
            });
        }
        existing.count += 1;
        hits.set(key, existing);
        next();
    };
}
//# sourceMappingURL=rateLimit.js.map