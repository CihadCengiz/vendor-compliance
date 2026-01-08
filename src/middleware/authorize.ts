import { Response, NextFunction } from "express";
import { AuthenticatedRequest } from "./authenticate";
import { Role } from "@prisma/client";
import { sendError } from "../utils/apiError";

// Simple role gate. This is meant to be used after `authenticate()`.
export function authorize(allowedRoles: Role[]) {
  return (
    req: AuthenticatedRequest,
    res: Response,
    next: NextFunction
  ) => {
    if (!req.auth) {
      return sendError(res, 401, "UNAUTHENTICATED", "Unauthenticated");
    }

    if (!allowedRoles.includes(req.auth.role)) {
      return sendError(res, 403, "FORBIDDEN", "Forbidden");
    }

    next();
  };
}
