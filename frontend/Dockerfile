FROM node:22-alpine
WORKDIR /app
ARG ASSESSMENT_API_ORIGIN=https://web-assessment-workbench-api.onrender.com
ENV ASSESSMENT_API_ORIGIN=$ASSESSMENT_API_ORIGIN
COPY package*.json ./
RUN npm install
COPY . .
RUN npm run build
EXPOSE 3000
CMD ["npm", "run", "start"]
