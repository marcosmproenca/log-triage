FROM python:3.12-slim
WORKDIR /app
COPY triage.py /app/triage.py
COPY samples /app/samples
ENTRYPOINT ["python3", "/app/triage.py"]
CMD ["/app/samples/incident.log"]
