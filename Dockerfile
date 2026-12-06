FROM node:22-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev --ignore-scripts
COPY . .
ENTRYPOINT ["node", "mcp/sva-forge-mcp.mjs"]
