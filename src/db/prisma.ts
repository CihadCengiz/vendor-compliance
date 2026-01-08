import { PrismaClient } from "@prisma/client";
import { PrismaPg } from "@prisma/adapter-pg";
import { Pool } from "pg";
import { env } from "../config/env";

// Prisma v7 can run on a pg Pool via the adapter. This gives us more control over
// low-level connection settings (like SSL) while still using Prisma's client API.
const needsSsl = /sslmode=require/i.test(env.DATABASE_URL) || /ssl=true/i.test(env.DATABASE_URL);

const pool = new Pool({
  connectionString: env.DATABASE_URL,
  // Common in managed Postgres environments where you don't have the CA chain locally.
  ...(needsSsl ? { ssl: { rejectUnauthorized: false } } : {})
});

const adapter = new PrismaPg(pool);

export const prisma = new PrismaClient({
  adapter,
  log: ["error", "warn"]
});

export async function disconnectPrisma(): Promise<void> {
  // Close both Prisma and the underlying pool so Node can exit cleanly.
  await prisma.$disconnect();
  await pool.end();
}
