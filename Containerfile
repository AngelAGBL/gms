FROM node:25-alpine
# Interpreters for dynamic script routes (.py/.sh/.bash/.zsh); tar and xz for the site backup.
RUN apk add --no-cache python3 bash zsh tar xz
WORKDIR /app
COPY ["package.json", "./"]
RUN ["npm", "install"]
EXPOSE 1965
CMD ["src/app.ts"]
COPY ["./", "./"]
