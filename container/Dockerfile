# The model behind AWS Enum's assistant. The model is downloaded while the image is built, so the
# container needs no internet when it starts, and the image can be carried to an offline network.
#
# Two targets:
#   cpu (the default in compose.yaml)  runs on any computer, about 3.5 GB
#   gpu                                the official Ollama image, with NVIDIA libraries, about 8 GB
ARG OLLAMA_VERSION=0.40.26

FROM ollama/ollama:${OLLAMA_VERSION} AS gpu
# Qwen 3.5 4B: Apache 2.0, about 3 GB. Any Ollama model name works here.
ARG MODEL=qwen3.5:4b
ENV OLLAMA_KEEP_ALIVE=30m
# The key Ollama makes on first start is only for signing in to ollama.com. It is removed so that no
# two copies of the image share one.
RUN ollama serve >/tmp/ollama.log 2>&1 & server=$!; \
    for _ in $(seq 1 30); do ollama list >/dev/null 2>&1 && break; sleep 1; done; \
    ollama pull "$MODEL" && kill "$server" && rm -f /root/.ollama/id_ed25519 /root/.ollama/id_ed25519.pub

FROM gpu AS trimmed
RUN rm -rf /usr/lib/ollama/cuda_* /usr/lib/ollama/mlx_cuda_* /usr/lib/ollama/include

FROM ubuntu:24.04 AS cpu
COPY --from=trimmed /usr/bin/ollama /usr/bin/ollama
COPY --from=trimmed /usr/lib/ollama /usr/lib/ollama
COPY --from=gpu /root/.ollama/models /root/.ollama/models
ENV OLLAMA_HOST=0.0.0.0:11434 OLLAMA_KEEP_ALIVE=30m
EXPOSE 11434
ENTRYPOINT ["/usr/bin/ollama"]
CMD ["serve"]
