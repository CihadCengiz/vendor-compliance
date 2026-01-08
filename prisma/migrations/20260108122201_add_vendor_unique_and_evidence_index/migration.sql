/*
  Warnings:

  - A unique constraint covering the columns `[organizationId,name]` on the table `Vendor` will be added. If there are existing duplicate values, this will fail.

*/
-- CreateIndex
CREATE INDEX "Evidence_vendorId_idx" ON "Evidence"("vendorId");

-- CreateIndex
CREATE UNIQUE INDEX "Vendor_organizationId_name_key" ON "Vendor"("organizationId", "name");
