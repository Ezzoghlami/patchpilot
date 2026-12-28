FROM python:3.12-slim
RUN pip install --no-cache-dir kopf kubernetes prometheus-client
COPY --from=anchore/grype:v0.124.0 /grype /usr/local/bin/grype
WORKDIR /app
COPY scan.py publish.py controller.py risk.py ./
ENV HOME=/tmp GRYPE_DB_CACHE_DIR=/tmp/grype-db
RUN useradd --uid 10001 --no-create-home patchpilot
USER 10001
CMD ["kopf", "run", "controller.py", "--standalone", "--namespace", "default"]
