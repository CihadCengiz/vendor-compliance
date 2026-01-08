"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const supertest_1 = __importDefault(require("supertest"));
// RBAC tests verify that routes correctly reject tokens without the required role.
jest.mock("../utils/jwt", () => ({
    signAccessToken: jest.fn(() => "access-token"),
    verifyAccessToken: jest.fn()
}));
const mockPrisma = {};
jest.mock("../db/prisma", () => ({
    prisma: mockPrisma,
    disconnectPrisma: jest.fn()
}));
const { app } = require("../app");
const jwt = require("../utils/jwt");
describe("rbac", () => {
    beforeEach(() => {
        jest.clearAllMocks();
    });
    it("GET /audit-logs returns 403 for a non-admin token", async () => {
        jwt.verifyAccessToken.mockReturnValueOnce({
            userId: "u1",
            organizationId: "org1",
            role: "MEMBER"
        });
        const res = await (0, supertest_1.default)(app)
            .get("/audit-logs")
            .set("Authorization", "Bearer member-token");
        expect(res.status).toBe(403);
        expect(res.body.code).toBe("FORBIDDEN");
    });
    it("GET /users returns 403 for VIEWER", async () => {
        jwt.verifyAccessToken.mockReturnValueOnce({
            userId: "u1",
            organizationId: "org1",
            role: "VIEWER"
        });
        const res = await (0, supertest_1.default)(app)
            .get("/users")
            .set("Authorization", "Bearer viewer-token");
        expect(res.status).toBe(403);
        expect(res.body.code).toBe("FORBIDDEN");
    });
});
//# sourceMappingURL=rbac.test.js.map