FROM python:3.12-slim

WORKDIR /app
RUN pip install --no-cache-dir flask==3.0.0

COPY app.py /app/app.py

ENV DOD_DB=/tmp/dod_target.db
ENV DOD_DOCROOT=/tmp/dod_docs

EXPOSE 8000
CMD ["python", "app.py"]
