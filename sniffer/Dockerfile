FROM python:3.12-slim

RUN apt-get update && apt-get install -y libpcap-dev tcpdump
RUN pip install scapy joblib scikit-learn requests

COPY rf_sklearn_model_20250906_0454.pkl /app/model.pkl
COPY detect_syn.py /app/detect_syn.py

WORKDIR /app
CMD ["python", "detect_syn.py"]