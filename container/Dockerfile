# The model behind AWS Enum's assistant. The model is downloaded while the image is built, so the
# container needs no internet when it starts, and the image can be carried to an offline network.
#
# Two targets:
#   cpu (the default in compose.yaml)  runs on any computer, about 5 GB
#   gpu                                the official Ollama image, with NVIDIA libraries, about 9 GB
# Building either one downloads the official Ollama image (3.5 GB) and the model (4.6 GB).
ARG OLLAMA_VERSION=0.40.26

FROM ollama/ollama:${OLLAMA_VERSION} AS gpu
# Gemma 4 E2B from Google: Apache 2.0, a 4.6 GB download. Any Ollama model name works here.
ARG MODEL=gemma4:e2b
# OLLAMA_NO_CLOUD keeps the server to itself. Without it, Ollama asks ollama.com for its lists of models when
# it starts and again later, whenever the computer is online.
ENV OLLAMA_KEEP_ALIVE=30m OLLAMA_NO_CLOUD=1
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
ENV OLLAMA_HOST=0.0.0.0:11434 OLLAMA_KEEP_ALIVE=30m OLLAMA_NO_CLOUD=1
EXPOSE 11434
ENTRYPOINT ["/usr/bin/ollama"]
CMD ["serve"]
