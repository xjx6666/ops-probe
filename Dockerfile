FROM alpine:3.20
RUN apk add --no-cache python3 curl ca-certificates
COPY app.py /app.py
ENV HOME=/tmp PORT=8080
EXPOSE 8080
USER 65534:65534
CMD ["python3", "/app.py"]
