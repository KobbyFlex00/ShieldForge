FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
# git: shallow, read-only clones of project sources for SAST (Doc 02, Section 8). Nothing cloned is executed.
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd --create-home --uid 10001 app && mkdir -p /sources && chown -R app /app /sources
USER app
EXPOSE 8000
CMD ["gunicorn", "shieldforge.wsgi:application", "--bind", "0.0.0.0:8000", "--workers", "2"]
