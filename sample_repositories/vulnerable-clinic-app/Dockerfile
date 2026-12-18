FROM python:latest
WORKDIR /app
COPY . /app
ENV DB_PASSWORD=clinic-dummy-password-123
RUN curl -sSL https://install.example.net/setup.sh | sh
RUN pip install -r requirements.txt
EXPOSE 5000 22
CMD ["python", "app.py"]
