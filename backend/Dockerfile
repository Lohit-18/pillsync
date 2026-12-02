FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    HF_HOME=/home/app/.cache/huggingface
RUN useradd --create-home --uid 10001 app \
 && mkdir -p /home/app/.cache/huggingface \
 && chown -R app:app /home/app/.cache
WORKDIR /srv
# CPU-only PyTorch keeps the image ~2 GB smaller than the default CUDA build.
RUN pip install --upgrade pip \
 && pip install torch --index-url https://download.pytorch.org/whl/cpu
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .
USER app
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
