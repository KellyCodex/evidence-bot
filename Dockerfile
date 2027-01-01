FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY evidencebot/ evidencebot/
RUN useradd --uid 1000 --create-home bot && mkdir cases && chown bot cases
USER bot
ENTRYPOINT ["python", "-m", "evidencebot", "--offline", "--quiet"]
CMD ["demo"]
