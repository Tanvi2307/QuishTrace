FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install headless OpenCV and Python ML/API stack (no GUI/X11 libs needed on Render)
RUN pip install --upgrade pip && \
    pip install \
      numpy \
      pandas \
      scipy \
      scikit-learn \
      joblib \
      opencv-python-headless \
      fastapi \
      uvicorn \
      pydantic

# Copy ML backend code, trained UCI model, and synthetic offline sample fixtures
COPY backend/ ./backend/
COPY data/samples/ ./data/samples/

EXPOSE 8000

CMD ["sh", "-c", "uvicorn backend.app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
