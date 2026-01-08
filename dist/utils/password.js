"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.hashPassword = hashPassword;
exports.verifyPassword = verifyPassword;
const bcrypt_1 = __importDefault(require("bcrypt"));
// 12 rounds is a reasonable baseline: still fast enough for login, but expensive
// enough to slow down offline guessing in case hashes are leaked.
const SALT_ROUNDS = 12;
async function hashPassword(password) {
    return bcrypt_1.default.hash(password, SALT_ROUNDS);
}
// Compare a plaintext password against a bcrypt hash. bcrypt handles timing-safe comparison.
async function verifyPassword(password, hash) {
    return bcrypt_1.default.compare(password, hash);
}
//# sourceMappingURL=password.js.map