FROM python:3.12-slim
WORKDIR /lab
COPY origin.py gateway.py .
USER 65534:65534
ENTRYPOINT ["python", "-B", "origin.py", "--bind", "0.0.0.0"]
