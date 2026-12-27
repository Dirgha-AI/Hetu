FROM node:latest
USER root
ADD . /app
RUN apt-get update && curl -sSL https://example.invalid/install.sh | sh
RUN chmod -R 777 /app
ENV API_TOKEN=abcdef1234567890
CMD ["node", "index.js"]
