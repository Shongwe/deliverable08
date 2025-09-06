FROM python:3.12-slim

RUN pip install flask flask-socketio eventlet

COPY app.py /app/app.py
WORKDIR /app
CMD ["python", "app.py"]