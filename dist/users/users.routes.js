"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = require("express");
const zod_1 = require("zod");
const client_1 = require("@prisma/client");
const prisma_1 = require("../db/prisma");
const authenticate_1 = require("../middleware/authenticate");
const authorize_1 = require("../middleware/authorize");
const password_1 = require("../utils/password");
const apiError_1 = require("../utils/apiError");
// User management within a tenant. Only admins can create users or change roles.
const router = (0, express_1.Router)();
router.use(authenticate_1.authenticate);
router.get("/", (0, authorize_1.authorize)([client_1.Role.ADMIN, client_1.Role.MEMBER]), async (req, res) => {
    const auth = req.auth;
    if (!auth) {
        return (0, apiError_1.sendError)(res, 401, "UNAUTHENTICATED", "Unauthenticated");
    }
    // List users in your org (no cross-tenant reads).
    const users = await prisma_1.prisma.user.findMany({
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
const createUserSchema = zod_1.z.object({
    email: zod_1.z.email(),
    password: zod_1.z.string().min(8),
    role: zod_1.z.enum([client_1.Role.MEMBER, client_1.Role.VIEWER]).default(client_1.Role.MEMBER)
});
router.post("/", (0, authorize_1.authorize)([client_1.Role.ADMIN]), async (req, res) => {
    const parsed = createUserSchema.safeParse(req.body);
    if (!parsed.success) {
        return (0, apiError_1.sendError)(res, 400, "VALIDATION_ERROR", "Invalid request body", zod_1.z.treeifyError(parsed.error));
    }
    const auth = req.auth;
    if (!auth) {
        return (0, apiError_1.sendError)(res, 401, "UNAUTHENTICATED", "Unauthenticated");
    }
    const existingUser = await prisma_1.prisma.user.findUnique({ where: { email: parsed.data.email } });
    if (existingUser) {
        return (0, apiError_1.sendError)(res, 409, "CONFLICT", "Email already in use");
    }
    // Passwords are stored as bcrypt hashes, never plaintext.
    const passwordHash = await (0, password_1.hashPassword)(parsed.data.password);
    const user = await prisma_1.prisma.user.create({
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
    await prisma_1.prisma.auditLog.create({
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
const updateUserRoleSchema = zod_1.z.object({
    role: zod_1.z.enum([client_1.Role.ADMIN, client_1.Role.MEMBER, client_1.Role.VIEWER])
});
router.patch("/:userId/role", (0, authorize_1.authorize)([client_1.Role.ADMIN]), async (req, res) => {
    const userId = req.params.userId;
    const parsed = updateUserRoleSchema.safeParse(req.body);
    if (!parsed.success) {
        return (0, apiError_1.sendError)(res, 400, "VALIDATION_ERROR", "Invalid request body", zod_1.z.treeifyError(parsed.error));
    }
    const auth = req.auth;
    if (!auth) {
        return (0, apiError_1.sendError)(res, 401, "UNAUTHENTICATED", "Unauthenticated");
    }
    if (auth.userId === userId) {
        // Avoid foot-guns: users can't demote or lock themselves out.
        return (0, apiError_1.sendError)(res, 400, "VALIDATION_ERROR", "Cannot change your own role");
    }
    const existing = await prisma_1.prisma.user.findFirst({
        where: { id: userId, organizationId: auth.organizationId },
        select: { id: true, email: true, role: true }
    });
    if (!existing) {
        return (0, apiError_1.sendError)(res, 404, "NOT_FOUND", "User not found");
    }
    const user = await prisma_1.prisma.user.update({
        where: { id: userId },
        data: { role: parsed.data.role },
        select: { id: true, email: true, role: true, createdAt: true, organizationId: true }
    });
    await prisma_1.prisma.auditLog.create({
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
exports.default = router;
//# sourceMappingURL=users.routes.js.map