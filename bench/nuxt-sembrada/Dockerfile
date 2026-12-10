FROM node:latest
WORKDIR /app
COPY . .
RUN npm install -g pnpm && pnpm install && pnpm build
ENV PORT=3010
EXPOSE 3010
CMD ["node", ".output/server/index.mjs"]
