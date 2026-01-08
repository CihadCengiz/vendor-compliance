"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = require("express");
const zod_1 = require("zod");
const client_1 = require("@prisma/client");
const prisma_1 = require("../db/prisma");
const authenticate_1 = require("../middleware/authenticate");
const authorize_1 = require("../middleware/authorize");
const apiError_1 = require("../utils/apiError");
// Audit log endpoints are intentionally ADMIN-only. The goal is to expose an immutable
// trail of "what changed" with optional actor attribution.
const router = (0, express_1.Router)();
router.use(authenticate_1.authenticate);
router.use((0, authorize_1.authorize)([client_1.Role.ADMIN]));
const listAuditLogsQuerySchema = zod_1.z.object({
    limit: zod_1.z.coerce.number().int().min(1).max(200).default(50),
    offset: zod_1.z.coerce.number().int().min(0).default(0),
    action: zod_1.z.string().min(1).optional(),
    entityType: zod_1.z.string().min(1).optional(),
    entityId: zod_1.z.string().min(1).optional(),
    actorId: zod_1.z.string().min(1).optional()
});
router.get("/", async (req, res) => {
    const parsed = listAuditLogsQuerySchema.safeParse(req.query);
    if (!parsed.success) {
        return (0, apiError_1.sendError)(res, 400, "VALIDATION_ERROR", "Invalid query", zod_1.z.treeifyError(parsed.error));
    }
    const auth = req.auth;
    if (!auth) {
        return (0, apiError_1.sendError)(res, 401, "UNAUTHENTICATED", "Unauthenticated");
    }
    const { limit, offset, action, entityType, entityId, actorId } = parsed.data;
    // Everything is filtered by organizationId so tenants can't read each other’s history.
    const logs = await prisma_1.prisma.auditLog.findMany({
        where: {
            organizationId: auth.organizationId,
            ...(action ? { action } : {}),
            ...(entityType ? { entityType } : {}),
            ...(entityId ? { entityId } : {}),
            ...(actorId ? { actorId } : {})
        },
        orderBy: { createdAt: "desc" },
        take: limit,
        skip: offset,
        include: {
            actor: { select: { id: true, email: true, role: true } }
        }
    });
    res.json({ logs, limit, offset });
});
router.get("/:auditLogId", async (req, res) => {
    const auditLogId = req.params.auditLogId;
    const auth = req.auth;
    if (!auth) {
        return (0, apiError_1.sendError)(res, 401, "UNAUTHENTICATED", "Unauthenticated");
    }
    const log = await prisma_1.prisma.auditLog.findFirst({
        where: { id: auditLogId, organizationId: auth.organizationId },
        include: {
            actor: { select: { id: true, email: true, role: true } }
        }
    });
    if (!log) {
        return (0, apiError_1.sendError)(res, 404, "NOT_FOUND", "Audit log not found");
    }
    res.json({ log });
});
exports.default = router;
//# sourceMappingURL=audit.routes.js.map