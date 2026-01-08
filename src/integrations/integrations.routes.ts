import { Router, type Request } from "express";
import crypto from "crypto";
import { z } from "zod";
import { EvidenceStatus, EvidenceType, Role } from "@prisma/client";
import { prisma } from "../db/prisma";
import { env } from "../config/env";
import { sendError } from "../utils/apiError";

// Webhook ingestion lives behind a signature so the endpoint can be exposed safely.
// The handler is "fast": it validates + enqueues work and returns 202. A background
// worker processes the queued events later.
type RawBodyRequest = Request & { rawBody?: Buffer };

const router = Router();

function normalizeSignature(sig: string): string {
  return sig.startsWith("sha256=") ? sig.slice("sha256=".length) : sig;
}

function verifyWebhookSignature(req: RawBodyRequest): boolean {
  if (!env.WEBHOOK_SECRET) return false;

  const signatureHeader = req.header("x-webhook-signature");
  if (!signatureHeader) return false;

  const rawBody = req.rawBody;
  if (!rawBody) return false;

  const provided = normalizeSignature(signatureHeader.trim());
  const expected = crypto
    .createHmac("sha256", env.WEBHOOK_SECRET)
    .update(rawBody)
    .digest("hex");

  const expectedBuf = Buffer.from(expected, "utf8");
  const providedBuf = Buffer.from(provided, "utf8");
  if (expectedBuf.length !== providedBuf.length) return false;

  // timingSafeEqual avoids leaking partial information about the correct signature.
  return crypto.timingSafeEqual(expectedBuf, providedBuf);
}

const evidenceTypeValues = Object.values(EvidenceType) as [EvidenceType, ...EvidenceType[]];
const evidenceStatusValues = Object.values(EvidenceStatus) as [EvidenceStatus, ...EvidenceStatus[]];

const evidenceWebhookSchema = z.object({
  vendorId: z.uuid(),
  type: z.enum(evidenceTypeValues),
  status: z.enum(evidenceStatusValues).optional(),
  expiresAt: z.coerce.date().optional()
});

router.post("/webhooks/evidence", async (req: RawBodyRequest, res) => {
  if (!env.WEBHOOK_SECRET) {
    return sendError(res, 501, "NOT_IMPLEMENTED", "Webhook integration not configured");
  }

  const rawBody = req.rawBody;
  if (!rawBody) {
    return sendError(res, 400, "VALIDATION_ERROR", "Missing raw request body");
  }

  if (!verifyWebhookSignature(req)) {
    return sendError(res, 401, "UNAUTHENTICATED", "Invalid signature");
  }

  const parsed = evidenceWebhookSchema.safeParse(req.body);
  if (!parsed.success) {
    return sendError(res, 400, "VALIDATION_ERROR", "Invalid request body", z.treeifyError(parsed.error));
  }

  // Dedupe based on the exact raw body. If the sender retries the same payload,
  // the DB unique constraint prevents duplicate work.
  const dedupeHash = crypto.createHash("sha256").update(rawBody).digest("hex");
  const payload = {
    vendorId: parsed.data.vendorId,
    type: parsed.data.type,
    status: parsed.data.status ?? EvidenceStatus.COLLECTED,
    expiresAt: parsed.data.expiresAt ? parsed.data.expiresAt.toISOString() : undefined
  };

  try {
    const evt = await prisma.integrationWebhookEvent.create({
      data: {
        type: "EVIDENCE",
        dedupeHash,
        payload
      },
      select: { id: true }
    });

    return res.status(202).json({ queued: true, eventId: evt.id });
  } catch (e) {
    const code = (e as { code?: string }).code;
    if (code === "P2002") {
      return res.status(202).json({ queued: true, deduped: true });
    }

    return sendError(res, 500, "INTERNAL_SERVER_ERROR", "Failed to queue webhook event");
  }
});

export default router;
