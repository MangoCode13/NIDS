FROM python:3.12-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tshark && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY monitor.py parser.py ./
CMD ["python", "-u", "monitor.py"]
