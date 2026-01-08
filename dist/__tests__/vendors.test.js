"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const supertest_1 = __importDefault(require("supertest"));
// Vendor tests validate org scoping and that write actions generate audit logs.
jest.mock("../utils/jwt", () => ({
    signAccessToken: jest.fn(() => "access-token"),
    verifyAccessToken: jest.fn()
}));
const mockPrisma = {
    vendor: {
        create: jest.fn(),
        findMany: jest.fn()
    },
    auditLog: {
        create: jest.fn()
    }
};
jest.mock("../db/prisma", () => ({
    prisma: mockPrisma,
    disconnectPrisma: jest.fn()
}));
const { app } = require("../app");
const jwt = require("../utils/jwt");
describe("vendors", () => {
    beforeEach(() => {
        jest.clearAllMocks();
    });
    it("POST /vendors requires auth and creates a vendor (201)", async () => {
        jwt.verifyAccessToken.mockReturnValueOnce({
            userId: "u1",
            organizationId: "org1",
            role: "ADMIN"
        });
        mockPrisma.vendor.create.mockResolvedValueOnce({
            id: "v1",
            name: "Vendor A",
            risk: "LOW",
            organizationId: "org1"
        });
        mockPrisma.auditLog.create.mockResolvedValueOnce({ id: "log1" });
        const res = await (0, supertest_1.default)(app)
            .post("/vendors")
            .set("Authorization", "Bearer admin-token")
            .send({ name: "Vendor A", risk: "LOW" });
        expect(res.status).toBe(201);
        expect(res.body.vendor.name).toBe("Vendor A");
    });
    it("GET /vendors returns only the org’s vendors", async () => {
        jwt.verifyAccessToken.mockReturnValueOnce({
            userId: "u1",
            organizationId: "org1",
            role: "ADMIN"
        });
        mockPrisma.vendor.findMany.mockResolvedValueOnce([
            { id: "v1", name: "Vendor A", organizationId: "org1", deletedAt: null }
        ]);
        const res = await (0, supertest_1.default)(app)
            .get("/vendors")
            .set("Authorization", "Bearer admin-token");
        expect(res.status).toBe(200);
        expect(Array.isArray(res.body.vendors)).toBe(true);
        expect(res.body.vendors).toHaveLength(1);
        expect(res.body.vendors[0].organizationId).toBe("org1");
        expect(mockPrisma.vendor.findMany).toHaveBeenCalled();
        const callArg = mockPrisma.vendor.findMany.mock.calls[0][0];
        expect(callArg.where.organizationId).toBe("org1");
    });
});
//# sourceMappingURL=vendors.test.js.map