FROM node:24-slim AS base
WORKDIR /app
RUN corepack enable

COPY package.json pnpm-workspace.yaml tsconfig.base.json tsconfig.json ./
COPY packages/app-ir/package.json packages/app-ir/
COPY packages/lovable/package.json packages/lovable/
COPY packages/scanner/package.json packages/scanner/
COPY apps/api/package.json apps/api/

RUN pnpm install --filter @sharable/scanner-api...

COPY packages packages
COPY apps/api apps/api

EXPOSE 4100
CMD ["pnpm", "--filter", "@sharable/scanner-api", "exec", "tsx", "src/dev.ts"]
