FROM node:22-alpine
# Interpreters for dynamic script routes (.py/.sh/.bash/.zsh); tar and xz for the site backup.
RUN apk add --no-cache python3 bash zsh tar xz
ENV NODE_ENV=production
WORKDIR /app
COPY ["package.json", "package-lock.json", "./"]
RUN ["npm", "ci", "--omit=dev"]
COPY ["src", "./src"]
EXPOSE 1965
CMD ["src/app.ts"]
