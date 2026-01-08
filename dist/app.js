"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.app = void 0;
const express_1 = __importDefault(require("express"));
const cors_1 = __importDefault(require("cors"));
const helmet_1 = __importDefault(require("helmet"));
const pino_http_1 = __importDefault(require("pino-http"));
const auth_routes_1 = __importDefault(require("./auth/auth.routes"));
const vendors_routes_1 = __importDefault(require("./vendors/vendors.routes"));
const audit_routes_1 = __importDefault(require("./audit/audit.routes"));
const users_routes_1 = __importDefault(require("./users/users.routes"));
const integrations_routes_1 = __importDefault(require("./integrations/integrations.routes"));
const prisma_1 = require("./db/prisma");
const env_1 = require("./config/env");
const apiError_1 = require("./utils/apiError");
// Express app wiring lives in its own module so tests can import `app`
// without starting a real HTTP listener.
exports.app = (0, express_1.default)();
// Basic security headers and cross-origin support. (CORS policy is permissive here
// since the backend may be used by multiple frontends during development.)
exports.app.use((0, helmet_1.default)());
exports.app.use((0, cors_1.default)());
exports.app.use(express_1.default.json({
    verify: (req, _res, buf) => {
        // We keep the raw request body so webhook signature verification can hash
        // the exact bytes that were sent (not a re-serialized JSON object).
        req.rawBody = buf;
    }
}));
if (env_1.env.NODE_ENV !== "test") {
    exports.app.use((0, pino_http_1.default)({
        redact: {
            // Avoid ever logging credentials/tokens. If you’re debugging auth, log explicit
            // non-sensitive fields instead of dumping headers wholesale.
            paths: ["req.headers.authorization", "req.headers.cookie", "res.headers['set-cookie']"],
            remove: true
        }
    }));
}
// Route modules are separated by domain area.
exports.app.use("/auth", auth_routes_1.default);
exports.app.use("/vendors", vendors_routes_1.default);
exports.app.use("/audit-logs", audit_routes_1.default);
exports.app.use("/users", users_routes_1.default);
exports.app.use("/integrations", integrations_routes_1.default);
exports.app.get("/health", async (_req, res) => {
    try {
        // Small DB ping so load balancers can detect whether Postgres connectivity is healthy.
        await prisma_1.prisma.$queryRaw `SELECT 1`;
        res.json({ status: "ok", db: "up" });
    }
    catch {
        res.status(503).json({ status: "degraded", db: "down" });
    }
});
exports.app.use((_req, res) => {
    // Consistent JSON errors (same shape as the rest of the API).
    (0, apiError_1.sendError)(res, 404, "NOT_FOUND", "Not found");
});
const errorHandler = (err, _req, res, _next) => {
    // In production you’d typically send this to a log/telemetry pipeline.
    console.error(err);
    (0, apiError_1.sendError)(res, 500, "INTERNAL_SERVER_ERROR", "Internal server error");
};
exports.app.use(errorHandler);
//# sourceMappingURL=app.js.map