"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const supertest_1 = __importDefault(require("supertest"));
// We mock JWT/password so the tests focus on route behavior and error handling.
jest.mock("../utils/jwt", () => ({
    signAccessToken: jest.fn(() => "access-token"),
    verifyAccessToken: jest.fn()
}));
jest.mock("../utils/password", () => ({
    hashPassword: jest.fn(async () => "hashed-password"),
    verifyPassword: jest.fn(async () => false)
}));
const mockPrisma = {
    user: { findUnique: jest.fn() },
    refreshToken: { findUnique: jest.fn() },
    $transaction: jest.fn()
};
jest.mock("../db/prisma", () => ({
    prisma: mockPrisma,
    disconnectPrisma: jest.fn()
}));
const { app } = require("../app");
const password = require("../utils/password");
describe("auth", () => {
    beforeEach(() => {
        jest.clearAllMocks();
    });
    it("POST /auth/register returns 201 with accessToken + refreshToken", async () => {
        mockPrisma.user.findUnique.mockResolvedValueOnce(null);
        const tx = {
            organization: { create: jest.fn(async () => ({ id: "org_1", name: "Acme" })) },
            user: { create: jest.fn(async () => ({ id: "user_1", role: "ADMIN", organizationId: "org_1" })) },
            refreshToken: { create: jest.fn(async () => ({ id: "rt_1" })) }
        };
        mockPrisma.$transaction.mockImplementationOnce(async (fn) => fn(tx));
        const res = await (0, supertest_1.default)(app).post("/auth/register").send({
            email: "admin@example.com",
            password: "password123",
            organizationName: "Acme"
        });
        expect(res.status).toBe(201);
        expect(res.body.accessToken).toBe("access-token");
        expect(res.body.token).toBe("access-token");
        expect(typeof res.body.refreshToken).toBe("string");
        expect(res.body.refreshToken.length).toBeGreaterThan(10);
    });
    it("POST /auth/login returns 401 on wrong password", async () => {
        mockPrisma.user.findUnique.mockResolvedValueOnce({
            id: "user_1",
            email: "admin@example.com",
            passwordHash: "hash",
            role: "ADMIN",
            organizationId: "org_1"
        });
        password.verifyPassword.mockResolvedValueOnce(false);
        const res = await (0, supertest_1.default)(app).post("/auth/login").send({
            email: "admin@example.com",
            password: "wrong"
        });
        expect(res.status).toBe(401);
        expect(res.body.code).toBe("UNAUTHENTICATED");
    });
    it("POST /auth/refresh returns 401 on invalid refresh token", async () => {
        mockPrisma.refreshToken.findUnique.mockResolvedValueOnce(null);
        const res = await (0, supertest_1.default)(app).post("/auth/refresh").send({
            refreshToken: "x".repeat(30)
        });
        expect(res.status).toBe(401);
        expect(res.body.code).toBe("UNAUTHENTICATED");
    });
});
//# sourceMappingURL=auth.test.js.map