FROM python:3.12-slim
RUN useradd --create-home --shell /bin/bash appuser
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY create_db.py app.py gunicorn.conf.py ./
RUN python create_db.py && chown -R appuser:appuser /app
USER appuser
ENV FLASK_APP=app.py
ENV FLASK_DEBUG=0
EXPOSE 5000
CMD ["gunicorn", "-c", "gunicorn.conf.py", "app:app"]
