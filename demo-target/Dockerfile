FROM python:3.12-slim
RUN pip install --no-cache-dir flask==3.0.*
WORKDIR /app
COPY app.py .
RUN useradd --uid 10002 demo
USER demo
EXPOSE 5000
CMD ["python", "app.py"]
