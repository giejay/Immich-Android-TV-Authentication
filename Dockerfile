FROM node:20.11-alpine

RUN mkdir /app

WORKDIR /app

COPY . ./

# --package-lock=false: the committed lockfile resolves several tarballs to a
# private Azure feed (401 without auth); install from the public registry instead.
RUN npm install --package-lock=false

EXPOSE 5000

CMD [ "node", "app.js" ]