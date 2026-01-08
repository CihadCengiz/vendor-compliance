import { type Response } from "express";

// Standard error body that the frontend can rely on.
export type ApiErrorBody = {
  code: string;
  message: string;
  details?: unknown;
};

// Helper for consistent JSON errors across routes/middleware.
export function sendError(
  res: Response,
  status: number,
  code: string,
  message: string,
  details?: unknown
): void {
  const body: ApiErrorBody = { code, message };
  if (details !== undefined) body.details = details;
  res.status(status).json(body);
}
