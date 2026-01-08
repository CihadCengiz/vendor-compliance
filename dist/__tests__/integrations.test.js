"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const supertest_1 = __importDefault(require("supertest"));
const crypto_1 = __importDefault(require("crypto"));
// Integration tests cover the "front door" of webhook ingestion: signature verification
// and dedupe behavior (without running the async worker).
const mockPrisma = {
    integrationWebhookEvent: {
        create: jest.fn()
    }
};
jest.mock("../db/prisma", () => ({
    prisma: mockPrisma,
    disconnectPrisma: jest.fn()
}));
const { app } = require("../app");
function signRawBody(raw, secret) {
    const hex = crypto_1.default.createHmac("sha256", secret).update(Buffer.from(raw)).digest("hex");
    return `sha256=${hex}`;
}
describe("integrations", () => {
    beforeEach(() => {
        jest.clearAllMocks();
    });
    it("POST /integrations/webhooks/evidence returns 401 on bad signature", async () => {
        const body = {
            vendorId: "11111111-1111-4111-8111-111111111111",
            type: "SOC2",
            status: "COLLECTED"
        };
        const raw = JSON.stringify(body);
        const res = await (0, supertest_1.default)(app)
            .post("/integrations/webhooks/evidence")
            .set("content-type", "application/json")
            .set("x-webhook-signature", "sha256=deadbeef")
            .send(raw);
        expect(res.status).toBe(401);
        expect(res.body.code).toBe("UNAUTHENTICATED");
    });
    it("POST /integrations/webhooks/evidence returns 202 and deduped: true on duplicate payload", async () => {
        const secret = process.env.WEBHOOK_SECRET ?? "test-webhook-secret";
        const body = {
            vendorId: "11111111-1111-4111-8111-111111111111",
            type: "SOC2",
            status: "COLLECTED"
        };
        const raw = JSON.stringify(body);
        const sig = signRawBody(raw, secret);
        mockPrisma.integrationWebhookEvent.create
            .mockResolvedValueOnce({ id: "evt_1" })
            .mockRejectedValueOnce({ code: "P2002" });
        const r1 = await (0, supertest_1.default)(app)
            .post("/integrations/webhooks/evidence")
            .set("content-type", "application/json")
            .set("x-webhook-signature", sig)
            .send(raw);
        expect(r1.status).toBe(202);
        expect(r1.body.queued).toBe(true);
        expect(r1.body.eventId).toBe("evt_1");
        const r2 = await (0, supertest_1.default)(app)
            .post("/integrations/webhooks/evidence")
            .set("content-type", "application/json")
            .set("x-webhook-signature", sig)
            .send(raw);
        expect(r2.status).toBe(202);
        expect(r2.body.queued).toBe(true);
        expect(r2.body.deduped).toBe(true);
    });
});
//# sourceMappingURL=integrations.test.js.map