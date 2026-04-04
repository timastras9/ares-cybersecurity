FROM python:3.12-slim
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake build-essential git libssl-dev pkg-config \
    iptables iproute2 \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs \
    && mkdir /tmp/liboqs/build && cd /tmp/liboqs/build \
    && cmake -DCMAKE_BUILD_TYPE=Release \
             -DBUILD_SHARED_LIBS=ON \
             -DOQS_USE_OPENSSL=ON \
             -DCMAKE_INSTALL_PREFIX=/usr/local .. \
    && make -j$(nproc) && make install \
    && echo "/usr/local/lib" > /etc/ld.so.conf.d/oqs.conf \
    && ldconfig && rm -rf /tmp/liboqs

ENV LD_LIBRARY_PATH=/usr/local/lib:$LD_LIBRARY_PATH

RUN pip install --no-cache-dir liboqs-python requests pyyaml
COPY attack_service.py .
EXPOSE 9200
CMD ["python3", "-u", "attack_service.py"]
