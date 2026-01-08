"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.sendError = sendError;
// Helper for consistent JSON errors across routes/middleware.
function sendError(res, status, code, message, details) {
    const body = { code, message };
    if (details !== undefined)
        body.details = details;
    res.status(status).json(body);
}
//# sourceMappingURL=apiError.js.map