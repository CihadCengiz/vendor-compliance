FROM node:20-alpine

WORKDIR /app

# Install dependencies first for better Docker layer caching.
COPY package.json package-lock.json ./
RUN npm ci

COPY prisma ./prisma
COPY prisma.config.ts ./

# Prisma needs DATABASE_URL at generate-time. This default keeps docker build working
# even when a real DB is injected later at runtime.
ARG DATABASE_URL=postgresql://postgres:postgres@localhost:5432/postgres?schema=public
ENV DATABASE_URL=$DATABASE_URL

RUN npx prisma generate

COPY jest.config.cjs ./
COPY tsconfig.json ./
COPY src ./src

# Compile TypeScript into dist/.
RUN npm run build

ENV NODE_ENV=production
EXPOSE 3000

CMD ["npm", "run", "start"]
