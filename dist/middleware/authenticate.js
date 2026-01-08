"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.authenticate = authenticate;
const jwt_1 = require("../utils/jwt");
const apiError_1 = require("../utils/apiError");
// Authentication is done with a standard Bearer JWT. If valid, we attach the parsed
// payload to req.auth so downstream handlers can enforce tenant boundaries.
function authenticate(req, res, next) {
    const authHeader = req.headers.authorization;
    if (!authHeader?.startsWith("Bearer ")) {
        return (0, apiError_1.sendError)(res, 401, "UNAUTHENTICATED", "Missing or invalid Authorization header");
    }
    const token = authHeader.split(" ")[1];
    try {
        const payload = (0, jwt_1.verifyAccessToken)(token);
        req.auth = payload;
        next();
    }
    catch {
        return (0, apiError_1.sendError)(res, 401, "UNAUTHENTICATED", "Invalid or expired token");
    }
}
//# sourceMappingURL=authenticate.js.map