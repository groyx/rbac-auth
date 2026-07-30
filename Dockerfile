FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /code

COPY pyproject.toml README.md ./
COPY rbac ./rbac

RUN pip install --no-cache-dir ".[postgres]"

# Приложение не пишет в файловую систему, root ему не нужен.
RUN useradd --create-home --uid 1000 app
USER app

EXPOSE 8000

CMD ["uvicorn", "rbac.app:app", "--host", "0.0.0.0", "--port", "8000"]
