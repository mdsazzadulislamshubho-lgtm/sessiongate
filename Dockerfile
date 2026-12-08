FROM mcr.microsoft.com/playwright:v1.49.1-jammy
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY server.js ./
COPY public ./public
ENV PORT=3100 HOST=0.0.0.0
EXPOSE 3100
CMD ["node", "server.js"]
