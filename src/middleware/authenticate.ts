import { Request, Response, NextFunction } from "express";
import { verifyAccessToken } from "../utils/jwt";
import { sendError } from "../utils/apiError";
import { AuthContext } from "./auth.types";

export interface AuthenticatedRequest extends Request {
    auth?: AuthContext;
}

// Authentication is done with a standard Bearer JWT. If valid, we attach the parsed
// payload to req.auth so downstream handlers can enforce tenant boundaries.
export function authenticate(
    req: AuthenticatedRequest,
    res: Response,
    next: NextFunction
) {
    const authHeader = req.headers.authorization;

    if (!authHeader?.startsWith("Bearer ")) {
        return sendError(res, 401, "UNAUTHENTICATED", "Missing or invalid Authorization header");
    }

    const token = authHeader.split(" ")[1];

    try {
        const payload = verifyAccessToken(token);
        req.auth = payload;
        next();
    } catch {
        return sendError(res, 401, "UNAUTHENTICATED", "Invalid or expired token");
    }
}
