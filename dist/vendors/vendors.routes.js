"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = require("express");
const zod_1 = require("zod");
const prisma_1 = require("../db/prisma");
const authenticate_1 = require("../middleware/authenticate");
const authorize_1 = require("../middleware/authorize");
const client_1 = require("@prisma/client");
const apiError_1 = require("../utils/apiError");
// Vendor + evidence endpoints. Everything is tenant-scoped via organizationId from the JWT.
const router = (0, express_1.Router)();
router.use(authenticate_1.authenticate);
const createVendorSchema = zod_1.z.object({
    name: zod_1.z.string().min(1),
    risk: zod_1.z.enum(client_1.VendorRisk)
});
router.post("/", (0, authorize_1.authorize)([client_1.Role.ADMIN, client_1.Role.MEMBER]), async (req, res) => {
    const parsed = createVendorSchema.safeParse(req.body);
    if (!parsed.success) {
        return (0, apiError_1.sendError)(res, 400, "VALIDATION_ERROR", "Invalid request body", zod_1.z.treeifyError(parsed.error));
    }
    const auth = req.auth;
    // Vendor names are unique within an organization (enforced at the DB level too).
    const vendor = await prisma_1.prisma.vendor.create({
        data: {
            name: parsed.data.name,
            risk: parsed.data.risk,
            organizationId: auth.organizationId
        }
    });
    // All write operations leave an audit trail.
    await prisma_1.prisma.auditLog.create({
        data: {
            action: "VENDOR_CREATED",
            entityType: "Vendor",
            entityId: vendor.id,
            metadata: { name: vendor.name, risk: vendor.risk },
            organizationId: auth.organizationId,
            actorId: auth.userId
        }
    });
    res.status(201).json({ vendor });
});
const listVendorsQuerySchema = zod_1.z.object({
    status: zod_1.z.enum(client_1.VendorStatus).optional(),
    limit: zod_1.z.coerce.number().int().min(1).max(100).default(20),
    offset: zod_1.z.coerce.number().int().min(0).default(0)
});
router.get("/", async (req, res) => {
    const parsed = listVendorsQuerySchema.safeParse(req.query);
    if (!parsed.success) {
        return (0, apiError_1.sendError)(res, 400, "VALIDATION_ERROR", "Invalid query", zod_1.z.treeifyError(parsed.error));
    }
    const auth = req.auth;
    const { status, limit, offset } = parsed.data;
    // List is always filtered by organization and excludes soft-deleted rows.
    const vendors = await prisma_1.prisma.vendor.findMany({
        where: {
            organizationId: auth.organizationId,
            deletedAt: null,
            ...(status ? { status } : {})
        },
        orderBy: { createdAt: "desc" },
        take: limit,
        skip: offset
    });
    res.json({ vendors, limit, offset });
});
router.get("/:vendorId", async (req, res) => {
    const vendorId = req.params.vendorId;
    const auth = req.auth;
    const vendor = await prisma_1.prisma.vendor.findFirst({
        where: {
            id: vendorId,
            organizationId: auth.organizationId,
            deletedAt: null
        },
        include: { evidence: true }
    });
    if (!vendor) {
        return (0, apiError_1.sendError)(res, 404, "NOT_FOUND", "Vendor not found");
    }
    res.json({ vendor });
});
const updateVendorSchema = zod_1.z.object({
    name: zod_1.z.string().min(1).optional(),
    risk: zod_1.z.enum(client_1.VendorRisk).optional(),
    status: zod_1.z.enum(client_1.VendorStatus).optional()
});
router.patch("/:vendorId", (0, authorize_1.authorize)([client_1.Role.ADMIN, client_1.Role.MEMBER]), async (req, res) => {
    const vendorId = req.params.vendorId;
    const parsed = updateVendorSchema.safeParse(req.body);
    if (!parsed.success) {
        return (0, apiError_1.sendError)(res, 400, "VALIDATION_ERROR", "Invalid request body", zod_1.z.treeifyError(parsed.error));
    }
    const auth = req.auth;
    const existing = await prisma_1.prisma.vendor.findFirst({
        where: { id: vendorId, organizationId: auth.organizationId, deletedAt: null }
    });
    if (!existing) {
        return (0, apiError_1.sendError)(res, 404, "NOT_FOUND", "Vendor not found");
    }
    // Update is intentionally two-step (read then write) so we can return a clean 404 for tenant mismatch.
    const vendor = await prisma_1.prisma.vendor.update({
        where: { id: vendorId },
        data: parsed.data
    });
    await prisma_1.prisma.auditLog.create({
        data: {
            action: "VENDOR_UPDATED",
            entityType: "Vendor",
            entityId: vendor.id,
            metadata: parsed.data,
            organizationId: auth.organizationId,
            actorId: auth.userId
        }
    });
    res.json({ vendor });
});
router.delete("/:vendorId", (0, authorize_1.authorize)([client_1.Role.ADMIN]), async (req, res) => {
    const vendorId = req.params.vendorId;
    const auth = req.auth;
    const existing = await prisma_1.prisma.vendor.findFirst({
        where: { id: vendorId, organizationId: auth.organizationId, deletedAt: null }
    });
    if (!existing) {
        return (0, apiError_1.sendError)(res, 404, "NOT_FOUND", "Vendor not found");
    }
    // Soft-delete: mark vendor archived and keep row for audit/history.
    const vendor = await prisma_1.prisma.vendor.update({
        where: { id: vendorId },
        data: { status: client_1.VendorStatus.ARCHIVED, deletedAt: new Date() }
    });
    await prisma_1.prisma.auditLog.create({
        data: {
            action: "VENDOR_ARCHIVED",
            entityType: "Vendor",
            entityId: vendor.id,
            organizationId: auth.organizationId,
            actorId: auth.userId
        }
    });
    res.status(204).send();
});
const createEvidenceSchema = zod_1.z.object({
    type: zod_1.z.enum(client_1.EvidenceType),
    status: zod_1.z.enum(client_1.EvidenceStatus).default(client_1.EvidenceStatus.REQUESTED),
    expiresAt: zod_1.z.coerce.date().optional()
});
router.post("/:vendorId/evidence", (0, authorize_1.authorize)([client_1.Role.ADMIN, client_1.Role.MEMBER]), async (req, res) => {
    const vendorId = req.params.vendorId;
    const parsed = createEvidenceSchema.safeParse(req.body);
    if (!parsed.success) {
        return (0, apiError_1.sendError)(res, 400, "VALIDATION_ERROR", "Invalid request body", zod_1.z.treeifyError(parsed.error));
    }
    const auth = req.auth;
    const vendor = await prisma_1.prisma.vendor.findFirst({
        where: { id: vendorId, organizationId: auth.organizationId, deletedAt: null }
    });
    if (!vendor) {
        return (0, apiError_1.sendError)(res, 404, "NOT_FOUND", "Vendor not found");
    }
    const evidence = await prisma_1.prisma.evidence.create({
        data: {
            vendorId,
            type: parsed.data.type,
            status: parsed.data.status,
            expiresAt: parsed.data.expiresAt
        }
    });
    await prisma_1.prisma.auditLog.create({
        data: {
            action: "EVIDENCE_CREATED",
            entityType: "Evidence",
            entityId: evidence.id,
            metadata: { vendorId, type: evidence.type, status: evidence.status, expiresAt: evidence.expiresAt },
            organizationId: auth.organizationId,
            actorId: auth.userId
        }
    });
    res.status(201).json({ evidence });
});
const updateEvidenceSchema = zod_1.z.object({
    status: zod_1.z.enum(["REQUESTED", "RECEIVED", "EXPIRED", "REJECTED"]).optional(),
    expiresAt: zod_1.z.coerce.date().nullable().optional()
});
router.patch("/:vendorId/evidence/:evidenceId", (0, authorize_1.authorize)([client_1.Role.ADMIN, client_1.Role.MEMBER]), async (req, res) => {
    const vendorId = req.params.vendorId;
    const evidenceId = req.params.evidenceId;
    const parsed = updateEvidenceSchema.safeParse(req.body);
    if (!parsed.success) {
        return (0, apiError_1.sendError)(res, 400, "VALIDATION_ERROR", "Invalid request body", zod_1.z.treeifyError(parsed.error));
    }
    const auth = req.auth;
    const vendor = await prisma_1.prisma.vendor.findFirst({
        where: { id: vendorId, organizationId: auth.organizationId, deletedAt: null },
        select: { id: true }
    });
    if (!vendor) {
        return (0, apiError_1.sendError)(res, 404, "NOT_FOUND", "Vendor not found");
    }
    const existingEvidence = await prisma_1.prisma.evidence.findFirst({
        where: { id: evidenceId, vendorId }
    });
    if (!existingEvidence) {
        return (0, apiError_1.sendError)(res, 404, "NOT_FOUND", "Evidence not found");
    }
    const evidence = await prisma_1.prisma.evidence.update({
        where: { id: evidenceId },
        data: {
            ...(parsed.data.status !== undefined && { status: parsed.data.status }),
            ...(parsed.data.expiresAt !== undefined && { expiresAt: parsed.data.expiresAt })
        }
    });
    await prisma_1.prisma.auditLog.create({
        data: {
            action: "EVIDENCE_UPDATED",
            entityType: "Evidence",
            entityId: evidence.id,
            metadata: { vendorId, ...parsed.data },
            organizationId: auth.organizationId,
            actorId: auth.userId
        }
    });
    res.json({ evidence });
});
router.get("/:vendorId/evidence", async (req, res) => {
    const vendorId = req.params.vendorId;
    const auth = req.auth;
    const vendor = await prisma_1.prisma.vendor.findFirst({
        where: { id: vendorId, organizationId: auth.organizationId, deletedAt: null },
        select: { id: true }
    });
    if (!vendor) {
        return (0, apiError_1.sendError)(res, 404, "NOT_FOUND", "Vendor not found");
    }
    const evidence = await prisma_1.prisma.evidence.findMany({
        where: { vendorId },
        orderBy: { createdAt: "desc" }
    });
    res.json({ evidence });
});
exports.default = router;
//# sourceMappingURL=vendors.routes.js.map