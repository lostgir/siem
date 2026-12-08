FROM python:3.11-slim
WORKDIR /app
# libev : boucle d'événements utilisée par le pilote Cassandra
RUN apt-get update && apt-get install -y --no-install-recommends libev4 && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
# L'application ne tourne pas en root
RUN useradd --create-home siem && mkdir -p /app/modeles && chown -R siem /app
USER siem
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
