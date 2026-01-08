import request from "supertest";

// These tests are intentionally light-weight: validate app wiring and "obvious" contracts
// without requiring a real Postgres instance.
type PrismaMock = {
  $queryRaw: jest.Mock<Promise<unknown>, any>;
  integrationWebhookEvent: {
    findMany: jest.Mock<Promise<unknown>, any>;
    update: jest.Mock<Promise<unknown>, any>;
  };
  $transaction: jest.Mock<Promise<unknown>, [(tx: PrismaMock) => Promise<unknown>]>;
};

const mockPrisma: PrismaMock = {
  $queryRaw: jest.fn(),
  integrationWebhookEvent: {
    findMany: jest.fn(),
    update: jest.fn()
  },
  $transaction: jest.fn()
};

// Prisma's $transaction API is used in the worker; this keeps tests compatible.
mockPrisma.$transaction.mockImplementation(async (fn: (tx: PrismaMock) => Promise<unknown>) => fn(mockPrisma));

jest.mock("../db/prisma", () => ({
  prisma: mockPrisma,
  disconnectPrisma: jest.fn()
}));

const { app } = require("../app");

describe("smoke", () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  it("GET /health returns ok when db is up", async () => {
    mockPrisma.$queryRaw.mockResolvedValueOnce(1);

    const res = await request(app).get("/health");

    expect(res.status).toBe(200);
    expect(res.body).toEqual({ status: "ok", db: "up" });
  });

  it("GET /health returns degraded when db is down", async () => {
    mockPrisma.$queryRaw.mockRejectedValueOnce(new Error("db down"));

    const res = await request(app).get("/health");

    expect(res.status).toBe(503);
    expect(res.body).toEqual({ status: "degraded", db: "down" });
  });

  it("GET /vendors without auth returns UNAUTHENTICATED", async () => {
    const res = await request(app).get("/vendors");

    expect(res.status).toBe(401);
    expect(res.body.code).toBe("UNAUTHENTICATED");
  });

  it("POST /auth/register invalid body returns VALIDATION_ERROR", async () => {
    const res = await request(app).post("/auth/register").send({});

    expect(res.status).toBe(400);
    expect(res.body.code).toBe("VALIDATION_ERROR");
  });
});
