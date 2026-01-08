import { Role } from "@prisma/client";

// AuthContext is attached to requests after JWT verification.
// It is intentionally small: just enough for tenant scoping + RBAC.
export interface AuthContext {
  userId: string;
  organizationId: string;
  role: Role;
}
