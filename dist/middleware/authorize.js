"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.authorize = authorize;
const apiError_1 = require("../utils/apiError");
// Simple role gate. This is meant to be used after `authenticate()`.
function authorize(allowedRoles) {
    return (req, res, next) => {
        if (!req.auth) {
            return (0, apiError_1.sendError)(res, 401, "UNAUTHENTICATED", "Unauthenticated");
        }
        if (!allowedRoles.includes(req.auth.role)) {
            return (0, apiError_1.sendError)(res, 403, "FORBIDDEN", "Forbidden");
        }
        next();
    };
}
//# sourceMappingURL=authorize.js.map