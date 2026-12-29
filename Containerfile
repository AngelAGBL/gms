FROM node:22-alpine
# Interpreters for dynamic script routes (.py/.sh/.bash/.zsh); tar and xz for the site backup.
RUN apk add --no-cache python3 bash zsh tar xz
ENV NODE_ENV=production
WORKDIR /app
# Rootless: everything runs as the base image's `node` user (uid/gid 1000). The mount points are
# created here and owned by it, so named volumes inherit the ownership; bind mounts keep the host's.
RUN mkdir -p /app/public /app/certs /etc/gms && chown -R node:node /app /etc/gms
COPY --chown=node:node ["package.json", "package-lock.json", "./"]
USER node
RUN ["npm", "ci", "--omit=dev"]
COPY --chown=node:node ["src", "./src"]
# 1965 is not a privileged port, so no capabilities are needed.
EXPOSE 1965
CMD ["src/app.ts"]
