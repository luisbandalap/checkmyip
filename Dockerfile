FROM docker.io/alpine:latest

EXPOSE 22/tcp 23/tcp 80/tcp

VOLUME ["/opt/checkmyip/data"]

WORKDIR /opt/checkmyip/data
COPY checkmyip.py /opt/checkmyip/checkmyip.py
COPY requirements.txt /opt/checkmyip/requirements.txt
RUN apk add --no-cache tini python3 py3-pip \
    && python3 -m venv /opt/checkmyip/venv \
    && /opt/checkmyip/venv/bin/pip install --no-cache-dir --only-binary=:all: -r /opt/checkmyip/requirements.txt \
    && /opt/checkmyip/venv/bin/python -c "from paramiko.kex_mlkem import KexMLKEM768X25519; assert KexMLKEM768X25519.is_available(), 'ML-KEM is unavailable'"
RUN chmod a+rx /opt/checkmyip/checkmyip.py

ENTRYPOINT ["/sbin/tini", "-s", "--"]

CMD ["/opt/checkmyip/venv/bin/python", "/opt/checkmyip/checkmyip.py"]
