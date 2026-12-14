FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY target_context ./target_context
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
