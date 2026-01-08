import bcrypt from "bcrypt";

// 12 rounds is a reasonable baseline: still fast enough for login, but expensive
// enough to slow down offline guessing in case hashes are leaked.
const SALT_ROUNDS = 12;

export async function hashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, SALT_ROUNDS);
}

// Compare a plaintext password against a bcrypt hash. bcrypt handles timing-safe comparison.
export async function verifyPassword(
  password: string,
  hash: string
): Promise<boolean> {
  return bcrypt.compare(password, hash);
}
