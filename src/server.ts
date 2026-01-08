import { Role } from "@prisma/client";
import { disconnectPrisma, prisma } from "./db/prisma";
import { env } from "./config/env";
import { app } from "./app";

// The server process does two things:
// 1) serve HTTP requests
// 2) process integration webhook events in the background (simple worker loop)
const server = app.listen(env.PORT, () => {
  console.log(`Server running on port ${env.PORT}`);
});

// Worker tuning knobs. These are intentionally small so you can reason about load,
// and so retries won't explode the DB during an outage.
const INTEGRATION_WORKER_INTERVAL_MS = 2_000;
const INTEGRATION_WORKER_BATCH_SIZE = 10;
const INTEGRATION_WORKER_MAX_ATTEMPTS = 8;

async function processIntegrationWebhookEvents(): Promise<void> {
  const now = new Date();

  // Pull a small batch of ready-to-run events. This keeps processing predictable
  // and avoids locking a huge pile of rows at once.
  const events = await prisma.integrationWebhookEvent.findMany({
    where: {
      status: "PENDING",
      nextAttemptAt: { lte: now }
    },
    orderBy: { receivedAt: "asc" },
    take: INTEGRATION_WORKER_BATCH_SIZE
  });

  for (const evt of events) {
    const nextAttempts = evt.attempts + 1;

    try {
      if (evt.type !== "EVIDENCE") {
        // Unknown event types should be marked as failed so we don't retry forever.
        await prisma.integrationWebhookEvent.update({
          where: { id: evt.id },
          data: {
            status: "FAILED",
            processedAt: new Date(),
            lastError: `Unsupported webhook type: ${evt.type}`,
            attempts: nextAttempts
          }
        });
        continue;
      }

      // Payload is stored as JSON in the DB. We treat it as "untrusted" data and
      // keep parsing minimal here since validation already happened at ingestion time.
      const payload = evt.payload as unknown as {
        vendorId: string;
        type: string;
        status: string;
        expiresAt?: string;
      };

      await prisma.$transaction(async (tx) => {
        // Soft-delete is used for vendors, so we always filter on deletedAt: null.
        const vendor = await tx.vendor.findFirst({
          where: { id: payload.vendorId, deletedAt: null },
          select: { id: true, organizationId: true }
        });

        if (!vendor) {
          throw new Error("Vendor not found");
        }

        // For the demo we attribute integration actions to the oldest admin user in the org.
        // In a production setup you'd likely have a dedicated "system" actor.
        const integrationActor = await tx.user.findFirst({
          where: { organizationId: vendor.organizationId, role: Role.ADMIN },
          orderBy: { createdAt: "asc" },
          select: { id: true }
        });

        if (!integrationActor) {
          throw new Error("No admin user exists for this organization");
        }

        const evidence = await tx.evidence.create({
          data: {
            vendorId: vendor.id,
            type: payload.type as any,
            status: payload.status as any,
            expiresAt: payload.expiresAt ? new Date(payload.expiresAt) : undefined
          }
        });

        // Every mutation writes an audit trail so the product can show "who did what" later.
        await tx.auditLog.create({
          data: {
            action: "INTEGRATION_EVIDENCE_UPSERTED",
            entityType: "Evidence",
            entityId: evidence.id,
            metadata: {
              vendorId: vendor.id,
              type: evidence.type,
              status: evidence.status,
              expiresAt: evidence.expiresAt,
              source: "integration",
              webhookEventId: evt.id
            },
            organizationId: vendor.organizationId,
            actorId: integrationActor.id
          }
        });

        // Mark the event as completed and attach useful references for debugging.
        await tx.integrationWebhookEvent.update({
          where: { id: evt.id },
          data: {
            status: "SUCCEEDED",
            processedAt: new Date(),
            lastError: null,
            attempts: nextAttempts,
            organizationId: vendor.organizationId,
            actorId: integrationActor.id,
            evidenceId: evidence.id
          }
        });
      });
    } catch (e) {
      const message = e instanceof Error ? e.message : "Unknown error";
      const isFinal = nextAttempts >= INTEGRATION_WORKER_MAX_ATTEMPTS;
      // Exponential backoff with a cap. We don't want one bad integration to spam the DB.
      const backoffMs = Math.min(60_000, 1_000 * 2 ** Math.min(10, nextAttempts));

      await prisma.integrationWebhookEvent.update({
        where: { id: evt.id },
        data: {
          status: isFinal ? "FAILED" : "PENDING",
          processedAt: isFinal ? new Date() : null,
          lastError: message,
          attempts: nextAttempts,
          nextAttemptAt: isFinal ? new Date() : new Date(Date.now() + backoffMs)
        }
      });
    }
  }
}

let integrationWorkerTimer: NodeJS.Timeout | undefined;

function startIntegrationWorker() {
  if (integrationWorkerTimer) return;
  integrationWorkerTimer = setInterval(() => {
    void processIntegrationWebhookEvents().catch((e) => {
      console.error(e);
    });
  }, INTEGRATION_WORKER_INTERVAL_MS);
}

startIntegrationWorker();

let shuttingDown = false;

async function shutdown(signal: string) {
  if (shuttingDown) return;
  shuttingDown = true;

  // Keep shutdown behavior predictable: stop taking new traffic, stop worker,
  // and cleanly close DB connections.
  console.log(`Shutting down (${signal})...`);

  const forceExitTimer = setTimeout(() => {
    process.exit(1);
  }, 10_000);

  try {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (integrationWorkerTimer) clearInterval(integrationWorkerTimer);
    await disconnectPrisma();
    clearTimeout(forceExitTimer);
    process.exit(0);
  } catch {
    process.exit(1);
  }
}

process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("SIGTERM", () => void shutdown("SIGTERM"));
