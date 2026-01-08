import { Router } from "express";
import { z } from "zod";
import { Role } from "@prisma/client";
import { prisma } from "../db/prisma";
import { authenticate, AuthenticatedRequest } from "../middleware/authenticate";
import { authorize } from "../middleware/authorize";
import { hashPassword } from "../utils/password";
import { sendError } from "../utils/apiError";

// User management within a tenant. Only admins can create users or change roles.
const router = Router();

router.use(authenticate);

router.get("/", authorize([Role.ADMIN, Role.MEMBER]), async (req: AuthenticatedRequest, res) => {
  const auth = req.auth;
  if (!auth) {
    return sendError(res, 401, "UNAUTHENTICATED", "Unauthenticated");
  }

  // List users in your org (no cross-tenant reads).
  const users = await prisma.user.findMany({
    where: { organizationId: auth.organizationId },
    orderBy: { createdAt: "desc" },
    select: {
      id: true,
      email: true,
      role: true,
      createdAt: true,
      organizationId: true
    }
  });

  res.json({ users });
});

const createUserSchema = z.object({
  email: z.email(),
  password: z.string().min(8),
  role: z.enum([Role.MEMBER, Role.VIEWER]).default(Role.MEMBER)
});

router.post("/", authorize([Role.ADMIN]), async (req: AuthenticatedRequest, res) => {
  const parsed = createUserSchema.safeParse(req.body);
  if (!parsed.success) {
    return sendError(res, 400, "VALIDATION_ERROR", "Invalid request body", z.treeifyError(parsed.error));
  }

  const auth = req.auth;
  if (!auth) {
    return sendError(res, 401, "UNAUTHENTICATED", "Unauthenticated");
  }

  const existingUser = await prisma.user.findUnique({ where: { email: parsed.data.email } });
  if (existingUser) {
    return sendError(res, 409, "CONFLICT", "Email already in use");
  }

  // Passwords are stored as bcrypt hashes, never plaintext.
  const passwordHash = await hashPassword(parsed.data.password);

  const user = await prisma.user.create({
    data: {
      email: parsed.data.email,
      passwordHash,
      role: parsed.data.role,
      organizationId: auth.organizationId
    },
    select: {
      id: true,
      email: true,
      role: true,
      createdAt: true,
      organizationId: true
    }
  });

  await prisma.auditLog.create({
    data: {
      action: "USER_CREATED",
      entityType: "User",
      entityId: user.id,
      metadata: { email: user.email, role: user.role },
      organizationId: auth.organizationId,
      actorId: auth.userId
    }
  });

  res.status(201).json({ user });
});

const updateUserRoleSchema = z.object({
  role: z.enum([Role.ADMIN, Role.MEMBER, Role.VIEWER])
});

router.patch("/:userId/role", authorize([Role.ADMIN]), async (req: AuthenticatedRequest, res) => {
  const userId = req.params.userId;

  const parsed = updateUserRoleSchema.safeParse(req.body);
  if (!parsed.success) {
    return sendError(res, 400, "VALIDATION_ERROR", "Invalid request body", z.treeifyError(parsed.error));
  }

  const auth = req.auth;
  if (!auth) {
    return sendError(res, 401, "UNAUTHENTICATED", "Unauthenticated");
  }

  if (auth.userId === userId) {
    // Avoid foot-guns: users can't demote or lock themselves out.
    return sendError(res, 400, "VALIDATION_ERROR", "Cannot change your own role");
  }

  const existing = await prisma.user.findFirst({
    where: { id: userId, organizationId: auth.organizationId },
    select: { id: true, email: true, role: true }
  });

  if (!existing) {
    return sendError(res, 404, "NOT_FOUND", "User not found");
  }

  const user = await prisma.user.update({
    where: { id: userId },
    data: { role: parsed.data.role },
    select: { id: true, email: true, role: true, createdAt: true, organizationId: true }
  });

  await prisma.auditLog.create({
    data: {
      action: "USER_ROLE_UPDATED",
      entityType: "User",
      entityId: user.id,
      metadata: { from: existing.role, to: user.role },
      organizationId: auth.organizationId,
      actorId: auth.userId
    }
  });

  res.json({ user });
});

export default router;
