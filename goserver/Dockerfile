# LinkSec·AutoTest AI — Go 后端镜像（唯一执行后端）
#
# 构建期只需要 Go；运行期镜像保留 Kali 工具链，扫描阶段直接调用 nmap/hydra 等。
# SQLite 数据库放在 /data，必须由 compose 持久化卷挂载。
FROM golang:1.24.4-bookworm AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w" -o /out/linksec-go ./cmd/linksec

FROM kalilinux/kali-rolling

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates \
       nmap masscan nikto hydra enum4linux whatweb gobuster \
       smbclient curl dnsutils net-tools nuclei fonts-noto-cjk \
    && (nuclei -update-templates 2>/dev/null || true) \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /out/linksec-go /usr/local/bin/linksec-go

ENV LINKSEC_GO_ADDR=0.0.0.0:5000 \
    LINKSEC_DB=/data/linksec.db

VOLUME ["/data"]
EXPOSE 5000

ENTRYPOINT ["/usr/local/bin/linksec-go"]
