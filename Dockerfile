FROM python:3.13-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY evidencebot/ evidencebot/
RUN useradd --uid 1000 --create-home bot && mkdir cases && chown bot cases
USER bot
ENTRYPOINT ["python", "-m", "evidencebot", "--offline", "--quiet"]
CMD ["demo"]
