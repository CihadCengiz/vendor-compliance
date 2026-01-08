"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = require("express");
const crypto_1 = __importDefault(require("crypto"));
const zod_1 = require("zod");
const client_1 = require("@prisma/client");
const prisma_1 = require("../db/prisma");
const env_1 = require("../config/env");
const apiError_1 = require("../utils/apiError");
const router = (0, express_1.Router)();
function normalizeSignature(sig) {
    return sig.startsWith("sha256=") ? sig.slice("sha256=".length) : sig;
}
function verifyWebhookSignature(req) {
    if (!env_1.env.WEBHOOK_SECRET)
        return false;
    const signatureHeader = req.header("x-webhook-signature");
    if (!signatureHeader)
        return false;
    const rawBody = req.rawBody;
    if (!rawBody)
        return false;
    const provided = normalizeSignature(signatureHeader.trim());
    const expected = crypto_1.default
        .createHmac("sha256", env_1.env.WEBHOOK_SECRET)
        .update(rawBody)
        .digest("hex");
    const expectedBuf = Buffer.from(expected, "utf8");
    const providedBuf = Buffer.from(provided, "utf8");
    if (expectedBuf.length !== providedBuf.length)
        return false;
    // timingSafeEqual avoids leaking partial information about the correct signature.
    return crypto_1.default.timingSafeEqual(expectedBuf, providedBuf);
}
const evidenceTypeValues = Object.values(client_1.EvidenceType);
const evidenceStatusValues = Object.values(client_1.EvidenceStatus);
const evidenceWebhookSchema = zod_1.z.object({
    vendorId: zod_1.z.uuid(),
    type: zod_1.z.enum(evidenceTypeValues),
    status: zod_1.z.enum(evidenceStatusValues).optional(),
    expiresAt: zod_1.z.coerce.date().optional()
});
router.post("/webhooks/evidence", async (req, res) => {
    if (!env_1.env.WEBHOOK_SECRET) {
        return (0, apiError_1.sendError)(res, 501, "NOT_IMPLEMENTED", "Webhook integration not configured");
    }
    const rawBody = req.rawBody;
    if (!rawBody) {
        return (0, apiError_1.sendError)(res, 400, "VALIDATION_ERROR", "Missing raw request body");
    }
    if (!verifyWebhookSignature(req)) {
        return (0, apiError_1.sendError)(res, 401, "UNAUTHENTICATED", "Invalid signature");
    }
    const parsed = evidenceWebhookSchema.safeParse(req.body);
    if (!parsed.success) {
        return (0, apiError_1.sendError)(res, 400, "VALIDATION_ERROR", "Invalid request body", zod_1.z.treeifyError(parsed.error));
    }
    // Dedupe based on the exact raw body. If the sender retries the same payload,
    // the DB unique constraint prevents duplicate work.
    const dedupeHash = crypto_1.default.createHash("sha256").update(rawBody).digest("hex");
    const payload = {
        vendorId: parsed.data.vendorId,
        type: parsed.data.type,
        status: parsed.data.status ?? client_1.EvidenceStatus.COLLECTED,
        expiresAt: parsed.data.expiresAt ? parsed.data.expiresAt.toISOString() : undefined
    };
    try {
        const evt = await prisma_1.prisma.integrationWebhookEvent.create({
            data: {
                type: "EVIDENCE",
                dedupeHash,
                payload
            },
            select: { id: true }
        });
        return res.status(202).json({ queued: true, eventId: evt.id });
    }
    catch (e) {
        const code = e.code;
        if (code === "P2002") {
            return res.status(202).json({ queued: true, deduped: true });
        }
        return (0, apiError_1.sendError)(res, 500, "INTERNAL_SERVER_ERROR", "Failed to queue webhook event");
    }
});
exports.default = router;
//# sourceMappingURL=integrations.routes.js.map