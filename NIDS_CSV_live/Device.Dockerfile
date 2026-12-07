FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 iputils-arping && rm -rf /var/lib/apt/lists/* && pip install --no-cache-dir pymodbus==3.6.9
WORKDIR /app
COPY device.py validation.py ./
ENTRYPOINT ["python", "-u", "/app/device.py"]
