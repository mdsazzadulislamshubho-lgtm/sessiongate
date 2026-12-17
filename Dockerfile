FROM node:24-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ffmpeg chromium ca-certificates fonts-noto && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY server.js ./
COPY public ./public
COPY studio.html ./studio.html
ENV PORT=3100 HOST=0.0.0.0 CHROMIUM_PATH=/usr/bin/chromium
EXPOSE 3100
CMD ["node", "server.js"]
