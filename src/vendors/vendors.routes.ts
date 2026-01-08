import { Router } from "express";
import { z } from "zod";
import { prisma } from "../db/prisma";
import { authenticate, AuthenticatedRequest } from "../middleware/authenticate";
import { authorize } from "../middleware/authorize";
import { EvidenceStatus, EvidenceType, Role, VendorRisk, VendorStatus } from "@prisma/client";
import { sendError } from "../utils/apiError";

// Vendor + evidence endpoints. Everything is tenant-scoped via organizationId from the JWT.
const router = Router();

router.use(authenticate);

const createVendorSchema = z.object({
  name: z.string().min(1),
  risk: z.enum(VendorRisk)
});

router.post("/", authorize([Role.ADMIN, Role.MEMBER]), async (req: AuthenticatedRequest, res) => {
  const parsed = createVendorSchema.safeParse(req.body);
  if (!parsed.success) {
    return sendError(res, 400, "VALIDATION_ERROR", "Invalid request body", z.treeifyError(parsed.error));
  }

  const auth = req.auth!;
  // Vendor names are unique within an organization (enforced at the DB level too).
  const vendor = await prisma.vendor.create({
    data: {
      name: parsed.data.name,
      risk: parsed.data.risk,
      organizationId: auth.organizationId
    }
  });

  // All write operations leave an audit trail.
  await prisma.auditLog.create({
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

const listVendorsQuerySchema = z.object({
  status: z.enum(VendorStatus).optional(),
  limit: z.coerce.number().int().min(1).max(100).default(20),
  offset: z.coerce.number().int().min(0).default(0)
});

router.get("/", async (req: AuthenticatedRequest, res) => {
  const parsed = listVendorsQuerySchema.safeParse(req.query);
  if (!parsed.success) {
    return sendError(res, 400, "VALIDATION_ERROR", "Invalid query", z.treeifyError(parsed.error));
  }

  const auth = req.auth!;
  const { status, limit, offset } = parsed.data;

  // List is always filtered by organization and excludes soft-deleted rows.
  const vendors = await prisma.vendor.findMany({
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

router.get("/:vendorId", async (req: AuthenticatedRequest, res) => {
  const vendorId = req.params.vendorId;
  const auth = req.auth!;

  const vendor = await prisma.vendor.findFirst({
    where: {
      id: vendorId,
      organizationId: auth.organizationId,
      deletedAt: null
    },
    include: { evidence: true }
  });

  if (!vendor) {
    return sendError(res, 404, "NOT_FOUND", "Vendor not found");
  }

  res.json({ vendor });
});

const updateVendorSchema = z.object({
  name: z.string().min(1).optional(),
  risk: z.enum(VendorRisk).optional(),
  status: z.enum(VendorStatus).optional()
});

router.patch("/:vendorId", authorize([Role.ADMIN, Role.MEMBER]), async (req: AuthenticatedRequest, res) => {
  const vendorId = req.params.vendorId;

  const parsed = updateVendorSchema.safeParse(req.body);
  if (!parsed.success) {
    return sendError(res, 400, "VALIDATION_ERROR", "Invalid request body", z.treeifyError(parsed.error));
  }

  const auth = req.auth!;
  const existing = await prisma.vendor.findFirst({
    where: { id: vendorId, organizationId: auth.organizationId, deletedAt: null }
  });

  if (!existing) {
    return sendError(res, 404, "NOT_FOUND", "Vendor not found");
  }

  // Update is intentionally two-step (read then write) so we can return a clean 404 for tenant mismatch.
  const vendor = await prisma.vendor.update({
    where: { id: vendorId },
    data: parsed.data
  });

  await prisma.auditLog.create({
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

router.delete("/:vendorId", authorize([Role.ADMIN]), async (req: AuthenticatedRequest, res) => {
  const vendorId = req.params.vendorId;
  const auth = req.auth!;

  const existing = await prisma.vendor.findFirst({
    where: { id: vendorId, organizationId: auth.organizationId, deletedAt: null }
  });

  if (!existing) {
    return sendError(res, 404, "NOT_FOUND", "Vendor not found");
  }

  // Soft-delete: mark vendor archived and keep row for audit/history.
  const vendor = await prisma.vendor.update({
    where: { id: vendorId },
    data: { status: VendorStatus.ARCHIVED, deletedAt: new Date() }
  });

  await prisma.auditLog.create({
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

const createEvidenceSchema = z.object({
  type: z.enum(EvidenceType),
  status: z.enum(EvidenceStatus).default(EvidenceStatus.REQUESTED),
  expiresAt: z.coerce.date().optional()
});

router.post("/:vendorId/evidence", authorize([Role.ADMIN, Role.MEMBER]), async (req: AuthenticatedRequest, res) => {
  const vendorId = req.params.vendorId;

  const parsed = createEvidenceSchema.safeParse(req.body);
  if (!parsed.success) {
    return sendError(res, 400, "VALIDATION_ERROR", "Invalid request body", z.treeifyError(parsed.error));
  }

  const auth = req.auth!;
  const vendor = await prisma.vendor.findFirst({
    where: { id: vendorId, organizationId: auth.organizationId, deletedAt: null }
  });

  if (!vendor) {
    return sendError(res, 404, "NOT_FOUND", "Vendor not found");
  }

  const evidence = await prisma.evidence.create({
    data: {
      vendorId,
      type: parsed.data.type,
      status: parsed.data.status,
      expiresAt: parsed.data.expiresAt
    }
  });

  await prisma.auditLog.create({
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

const updateEvidenceSchema = z.object({
  status: z.enum(["REQUESTED", "RECEIVED", "EXPIRED", "REJECTED"]).optional(),
  expiresAt: z.coerce.date().nullable().optional()
});

router.patch(
  "/:vendorId/evidence/:evidenceId",
  authorize([Role.ADMIN, Role.MEMBER]),
  async (req: AuthenticatedRequest, res) => {
    const vendorId = req.params.vendorId;
    const evidenceId = req.params.evidenceId;

    const parsed = updateEvidenceSchema.safeParse(req.body);
    if (!parsed.success) {
      return sendError(res, 400, "VALIDATION_ERROR", "Invalid request body", z.treeifyError(parsed.error));
    }

    const auth = req.auth!;
    const vendor = await prisma.vendor.findFirst({
      where: { id: vendorId, organizationId: auth.organizationId, deletedAt: null },
      select: { id: true }
    });

    if (!vendor) {
      return sendError(res, 404, "NOT_FOUND", "Vendor not found");
    }

    const existingEvidence = await prisma.evidence.findFirst({
      where: { id: evidenceId, vendorId }
    });

    if (!existingEvidence) {
      return sendError(res, 404, "NOT_FOUND", "Evidence not found");
    }

    const evidence = await prisma.evidence.update({
      where: { id: evidenceId },
      data: {
        ...(parsed.data.status !== undefined && { status: parsed.data.status as EvidenceStatus }),
        ...(parsed.data.expiresAt !== undefined && { expiresAt: parsed.data.expiresAt })
      }
    });

    await prisma.auditLog.create({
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
  }
);

router.get("/:vendorId/evidence", async (req: AuthenticatedRequest, res) => {
  const vendorId = req.params.vendorId;
  const auth = req.auth!;

  const vendor = await prisma.vendor.findFirst({
    where: { id: vendorId, organizationId: auth.organizationId, deletedAt: null },
    select: { id: true }
  });

  if (!vendor) {
    return sendError(res, 404, "NOT_FOUND", "Vendor not found");
  }

  const evidence = await prisma.evidence.findMany({
    where: { vendorId },
    orderBy: { createdAt: "desc" }
  });

  res.json({ evidence });
});

export default router;
