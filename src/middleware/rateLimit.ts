import { type Request, type Response, type NextFunction } from "express";
import { sendError } from "../utils/apiError";

// Tiny in-memory rate limiter. This is not meant for horizontally-scaled production
// by itself, but it demonstrates the contract and error behavior we'd want.
export function rateLimit(options: {
  windowMs: number;
  max: number;
  keyGenerator?: (req: Request) => string;
}) {
  const hits = new Map<string, { count: number; resetAt: number }>();
  const keyGenerator = options.keyGenerator ?? ((req: Request) => req.ip ?? "unknown");

  return (req: Request, res: Response, next: NextFunction) => {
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
      return sendError(res, 429, "RATE_LIMITED", "Too many requests", {
        retryAfterSeconds
      });
    }

    existing.count += 1;
    hits.set(key, existing);
    next();
  };
}
