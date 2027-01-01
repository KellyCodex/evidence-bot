FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY evidencebot/ evidencebot/
RUN useradd --uid 1000 --create-home bot && mkdir cases && chown bot cases
USER bot
ENTRYPOINT ["python", "-m", "evidencebot", "--offline", "--quiet"]
CMD ["demo"]
