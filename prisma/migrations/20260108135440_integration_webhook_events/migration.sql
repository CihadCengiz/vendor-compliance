-- CreateEnum
CREATE TYPE "IntegrationWebhookEventType" AS ENUM ('EVIDENCE');

-- CreateEnum
CREATE TYPE "IntegrationWebhookEventStatus" AS ENUM ('PENDING', 'SUCCEEDED', 'FAILED');

-- CreateTable
CREATE TABLE "IntegrationWebhookEvent" (
    "id" TEXT NOT NULL,
    "type" "IntegrationWebhookEventType" NOT NULL,
    "dedupeHash" TEXT NOT NULL,
    "payload" JSONB NOT NULL,
    "receivedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "processedAt" TIMESTAMP(3),
    "status" "IntegrationWebhookEventStatus" NOT NULL DEFAULT 'PENDING',
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "nextAttemptAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastError" TEXT,
    "organizationId" TEXT,
    "actorId" TEXT,
    "evidenceId" TEXT,

    CONSTRAINT "IntegrationWebhookEvent_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "IntegrationWebhookEvent_dedupeHash_key" ON "IntegrationWebhookEvent"("dedupeHash");

-- CreateIndex
CREATE INDEX "IntegrationWebhookEvent_status_nextAttemptAt_idx" ON "IntegrationWebhookEvent"("status", "nextAttemptAt");

-- CreateIndex
CREATE INDEX "IntegrationWebhookEvent_type_receivedAt_idx" ON "IntegrationWebhookEvent"("type", "receivedAt");
