FROM python:3.12.8-slim
WORKDIR /app
COPY pyproject.toml Makefile ./
COPY src ./src
COPY tests ./tests
RUN pip install --no-cache-dir pytest==8.3.4
CMD ["make", "run"]