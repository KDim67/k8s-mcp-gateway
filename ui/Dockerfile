# syntax=docker/dockerfile:1

FROM node:22-alpine AS build

WORKDIR /app

COPY package.json package-lock.json ./
RUN --mount=type=cache,target=/root/.npm \
    npm ci --no-audit --no-fund

COPY . .
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.27-alpine AS runtime

COPY --link nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build --link /app/dist /usr/share/nginx/html

LABEL org.opencontainers.image.source="https://github.com/KDim67/k8s-mcp-gateway"

USER 101:101
EXPOSE 8080
