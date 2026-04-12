FROM nginx:1.27-alpine

# Hardened reference target for defensive training.
# No application code, no parameters, no shell endpoints,
# no auth surface, no database, no upload paths.
# Serves static content only. Used to train the NEMESIS
# defender on normal-traffic baselines so it can learn to
# distinguish benign HTTP from genuine threat patterns.

RUN apk add --no-cache curl \
    && rm -rf /etc/nginx/conf.d/default.conf \
    && rm -rf /usr/share/nginx/html/*

COPY nginx.conf /etc/nginx/nginx.conf
COPY html/ /usr/share/nginx/html/

RUN chown -R nginx:nginx /usr/share/nginx/html \
    && chmod -R a-w /usr/share/nginx/html

EXPOSE 80

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
    CMD curl -fsS http://127.0.0.1/healthz || exit 1

USER nginx
CMD ["nginx", "-g", "daemon off;"]
