# Build the dashboard (Vite) and serve the static files with nginx.
#
# The API base URL is baked at build time (Vite). The default works when the browser runs on the
# same machine as the API. For LAN/mobile use, pass --build-arg VITE_API_BASE_URL=http://<lan-ip>:8000
# (compose reads it from PHISHGUARD_DASHBOARD_API_URL).
FROM node:20-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
ARG VITE_API_BASE_URL=http://127.0.0.1:8000
ENV VITE_API_BASE_URL=$VITE_API_BASE_URL
RUN npm run build

FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80
