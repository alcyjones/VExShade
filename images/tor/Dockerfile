FROM alpine:3.20

RUN apk add --no-cache tor python3 \
    && mkdir -p /var/lib/tor \
    && chown -R tor:tor /var/lib/tor

COPY images/tor/entrypoint.py /usr/local/bin/entrypoint.py
RUN chmod 755 /usr/local/bin/entrypoint.py

# roda sem root e sem capabilities (portas 9050/9051 > 1024; /var/lib/tor pertence a tor)
USER tor

EXPOSE 9050 9051

ENTRYPOINT ["python3", "/usr/local/bin/entrypoint.py"]
