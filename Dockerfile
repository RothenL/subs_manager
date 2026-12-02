# syntax=docker/dockerfile:1

# ---------- 构建阶段：仅用于校验（纯标准库，无需安装依赖） ----------
FROM python:3.13-alpine AS builder
WORKDIR /src
COPY sbm/ ./sbm/
COPY web/ ./web/
COPY tests/ ./tests/
COPY run.py ./
# 构建期跑一遍单元测试，镜像出问题能尽早失败
RUN python -m unittest discover -s tests -t . -v

# ---------- 运行阶段 ----------
FROM python:3.13-alpine

LABEL org.opencontainers.image.title="SBM 订阅节点管理器" \
      org.opencontainers.image.description="轻量级代理订阅与节点管理器" \
      org.opencontainers.image.source="https://github.com/RothenL/subs_manager" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    SBM_HOST=0.0.0.0 \
    SBM_PORT=8787 \
    SBM_DATA_DIR=/data

# 非 root 运行
RUN addgroup -S sbm && adduser -S -G sbm -h /app sbm

WORKDIR /app
COPY --from=builder /src/sbm ./sbm
COPY --from=builder /src/web ./web
COPY --from=builder /src/run.py ./

RUN mkdir -p /data && chown -R sbm:sbm /app /data
USER sbm

# 注意：这里刻意不声明 VOLUME /data。
# 声明 VOLUME 会让每次 `docker run` 自动创建匿名卷，重跑后数据看似"丢失"。
# 持久化请由使用者显式挂载（compose 已配置 ./data:/data），见 README「数据持久化」。
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8787/api/overview', timeout=4).status==200 else 1)"

ENTRYPOINT ["python", "run.py"]
CMD ["--no-browser"]
