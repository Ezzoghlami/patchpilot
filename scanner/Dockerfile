FROM python:3.15-slim
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
COPY --from=anchore/grype:v0.124.0 /grype /usr/local/bin/grype
WORKDIR /app
COPY scan.py publish.py controller.py risk.py ./
ENV HOME=/tmp GRYPE_DB_CACHE_DIR=/var/lib/grype GRYPE_CHECK_FOR_APP_UPDATE=false PYTHONDONTWRITEBYTECODE=1
RUN useradd --uid 10001 --no-create-home patchpilot
USER 10001
CMD ["kopf", "run", "controller.py", "--standalone", "--namespace", "default"]
