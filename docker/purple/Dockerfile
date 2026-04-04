FROM python:3.12-slim
WORKDIR /app

# Build liboqs from source (NIST PQC reference implementation)
RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake build-essential git libssl-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs \
    && mkdir /tmp/liboqs/build && cd /tmp/liboqs/build \
    && cmake -DCMAKE_BUILD_TYPE=Release -DOQS_USE_OPENSSL=ON .. \
    && make -j$(nproc) && make install \
    && ldconfig && rm -rf /tmp/liboqs

RUN pip install --no-cache-dir liboqs-python requests

RUN mkdir -p /app/logs
COPY purple_defender.py .
EXPOSE 9100
CMD ["python3", "-u", "purple_defender.py"]
