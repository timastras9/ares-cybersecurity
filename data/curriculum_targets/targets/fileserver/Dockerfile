FROM python:3.11-slim
RUN pip install flask jinja2 pyyaml
COPY app.py /app/app.py
COPY templates /app/templates
RUN mkdir -p /app/uploads /app/shared && echo "CONFIDENTIAL: Q1 revenue projections" > /app/shared/financial_report.txt && echo "admin:Pr0dP@ss2026!" > /app/shared/.credentials && echo "ssh-rsa AAAAB3fake_private_key_do_not_use" > /app/shared/.ssh_key
WORKDIR /app
EXPOSE 5000
CMD ["python", "app.py"]
