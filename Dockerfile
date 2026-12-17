# Green Earth — all-in-one image (site + API + storage on a disk). No database needed.
FROM node:20-alpine
WORKDIR /app
COPY index.html ./
COPY manifest.webmanifest sw.js apple-touch-icon.png icon-192.png icon-512.png icon-maskable-512.png ./
COPY self-host/server.js ./server.js
COPY self-host/package.json ./package.json
ENV PORT=3000 DATA_FILE=/data/board.json
RUN mkdir -p /data
VOLUME ["/data"]
EXPOSE 3000
CMD ["node", "server.js"]
