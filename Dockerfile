# KERBIQ MCP server (stdio). Used by MCP directories such as Glama for automated checks.
FROM node:22-alpine
WORKDIR /app
COPY mcp/package.json ./
COPY mcp/server.js ./
COPY mcp/bin ./bin
RUN npm install --omit=dev --no-audit --no-fund && npm cache clean --force
ENV NODE_ENV=production
USER node
ENTRYPOINT ["node", "bin/kerbiq-mcp.js"]
