"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.prisma = void 0;
exports.disconnectPrisma = disconnectPrisma;
const client_1 = require("@prisma/client");
const adapter_pg_1 = require("@prisma/adapter-pg");
const pg_1 = require("pg");
const env_1 = require("../config/env");
// Prisma v7 can run on a pg Pool via the adapter. This gives us more control over
// low-level connection settings (like SSL) while still using Prisma's client API.
const needsSsl = /sslmode=require/i.test(env_1.env.DATABASE_URL) || /ssl=true/i.test(env_1.env.DATABASE_URL);
const pool = new pg_1.Pool({
    connectionString: env_1.env.DATABASE_URL,
    // Common in managed Postgres environments where you don't have the CA chain locally.
    ...(needsSsl ? { ssl: { rejectUnauthorized: false } } : {})
});
const adapter = new adapter_pg_1.PrismaPg(pool);
exports.prisma = new client_1.PrismaClient({
    adapter,
    log: ["error", "warn"]
});
async function disconnectPrisma() {
    // Close both Prisma and the underlying pool so Node can exit cleanly.
    await exports.prisma.$disconnect();
    await pool.end();
}
//# sourceMappingURL=prisma.js.map