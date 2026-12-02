FROM python:3.12-slim
WORKDIR /opt/gate
COPY gate.py policy.py baseline.py example.json ./
USER 65534:65534
ENTRYPOINT ["python","-B","gate.py"]
CMD ["serve","example.json"]
