FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 動かすリリース（vendor/demo_insight-<版>/ を取り込む）
ARG INSIGHT_VERSION=1.4.3
COPY vendor/demo_insight-${INSIGHT_VERSION}/demo_insight/ /app/demo_insight/

USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "demo_insight.app:app", "--host", "0.0.0.0", "--port", "8000"]
