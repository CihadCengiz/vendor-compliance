import express, { type ErrorRequestHandler } from "express";
import cors from "cors";
import helmet from "helmet";
import pinoHttp from "pino-http";
import authRoutes from "./auth/auth.routes";
import vendorRoutes from "./vendors/vendors.routes";
import auditRoutes from "./audit/audit.routes";
import userRoutes from "./users/users.routes";
import integrationRoutes from "./integrations/integrations.routes";
import { prisma } from "./db/prisma";
import { env } from "./config/env";
import { sendError } from "./utils/apiError";

// Express app wiring lives in its own module so tests can import `app`
// without starting a real HTTP listener.
export const app = express();

// Basic security headers and cross-origin support. (CORS policy is permissive here
// since the backend may be used by multiple frontends during development.)
app.use(helmet());
app.use(cors());
app.use(
  express.json({
    verify: (req, _res, buf) => {
      // We keep the raw request body so webhook signature verification can hash
      // the exact bytes that were sent (not a re-serialized JSON object).
      (req as unknown as { rawBody?: Buffer }).rawBody = buf;
    }
  })
);

if (env.NODE_ENV !== "test") {
  app.use(
    pinoHttp({
      redact: {
        // Avoid ever logging credentials/tokens. If you’re debugging auth, log explicit
        // non-sensitive fields instead of dumping headers wholesale.
        paths: ["req.headers.authorization", "req.headers.cookie", "res.headers['set-cookie']"],
        remove: true
      }
    })
  );
}

// Route modules are separated by domain area.
app.use("/auth", authRoutes);
app.use("/vendors", vendorRoutes);
app.use("/audit-logs", auditRoutes);
app.use("/users", userRoutes);
app.use("/integrations", integrationRoutes);

app.get("/health", async (_req, res) => {
  try {
    // Small DB ping so load balancers can detect whether Postgres connectivity is healthy.
    await prisma.$queryRaw`SELECT 1`;
    res.json({ status: "ok", db: "up" });
  } catch {
    res.status(503).json({ status: "degraded", db: "down" });
  }
});

app.use((_req, res) => {
  // Consistent JSON errors (same shape as the rest of the API).
  sendError(res, 404, "NOT_FOUND", "Not found");
});

const errorHandler: ErrorRequestHandler = (err, _req, res, _next) => {
  // In production you’d typically send this to a log/telemetry pipeline.
  console.error(err);
  sendError(res, 500, "INTERNAL_SERVER_ERROR", "Internal server error");
};

app.use(errorHandler);
