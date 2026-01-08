import { Router } from "express";
import { z } from "zod";
import { Role } from "@prisma/client";
import { prisma } from "../db/prisma";
import { authenticate, AuthenticatedRequest } from "../middleware/authenticate";
import { authorize } from "../middleware/authorize";
import { sendError } from "../utils/apiError";

// Audit log endpoints are intentionally ADMIN-only. The goal is to expose an immutable
// trail of "what changed" with optional actor attribution.
const router = Router();

router.use(authenticate);
router.use(authorize([Role.ADMIN]));

const listAuditLogsQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(200).default(50),
  offset: z.coerce.number().int().min(0).default(0),
  action: z.string().min(1).optional(),
  entityType: z.string().min(1).optional(),
  entityId: z.string().min(1).optional(),
  actorId: z.string().min(1).optional()
});

router.get("/", async (req: AuthenticatedRequest, res) => {
  const parsed = listAuditLogsQuerySchema.safeParse(req.query);
  if (!parsed.success) {
    return sendError(res, 400, "VALIDATION_ERROR", "Invalid query", z.treeifyError(parsed.error));
  }

  const auth = req.auth;
  if (!auth) {
    return sendError(res, 401, "UNAUTHENTICATED", "Unauthenticated");
  }

  const { limit, offset, action, entityType, entityId, actorId } = parsed.data;

  // Everything is filtered by organizationId so tenants can't read each other’s history.
  const logs = await prisma.auditLog.findMany({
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

router.get("/:auditLogId", async (req: AuthenticatedRequest, res) => {
  const auditLogId = req.params.auditLogId;

  const auth = req.auth;
  if (!auth) {
    return sendError(res, 401, "UNAUTHENTICATED", "Unauthenticated");
  }

  const log = await prisma.auditLog.findFirst({
    where: { id: auditLogId, organizationId: auth.organizationId },
    include: {
      actor: { select: { id: true, email: true, role: true } }
    }
  });

  if (!log) {
    return sendError(res, 404, "NOT_FOUND", "Audit log not found");
  }

  res.json({ log });
});

export default router;
