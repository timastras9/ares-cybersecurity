FROM python:3.11-slim
RUN pip install flask jinja2 pyyaml
COPY app.py /app/app.py
WORKDIR /app
EXPOSE 5000
CMD ["python", "app.py"]
