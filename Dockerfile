FROM node:22-alpine
ENV NODE_ENV=production PORT=8080
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev --ignore-scripts
COPY src ./src
COPY vendor ./vendor
USER node
EXPOSE 8080
CMD ["node", "src/terabox-container.js"]
