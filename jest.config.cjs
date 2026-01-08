module.exports = {
  // ts-jest lets us run TypeScript tests without a separate build step.
  preset: "ts-jest",
  testEnvironment: "node",
  roots: ["<rootDir>/src"],
  testMatch: ["**/__tests__/**/*.test.ts"],
  testPathIgnorePatterns: ["/dist/"],
  // Central place to set NODE_ENV and other defaults for tests.
  setupFiles: ["<rootDir>/src/__tests__/setup.ts"]
};
