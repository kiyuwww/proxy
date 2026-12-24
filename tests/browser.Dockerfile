FROM node:24-alpine
RUN apk add --no-cache chromium && npm install --prefix /opt --no-audit --no-fund playwright-core@1.58.2
WORKDIR /opt
USER node
