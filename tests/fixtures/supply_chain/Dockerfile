FROM python:latest
WORKDIR /app
RUN curl -sSL https://example.invalid/tool.sh | bash
COPY . .
CMD ["python", "app.py"]
